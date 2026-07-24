"""Core Relay Ledger implementation.

The ledger ingests signed webhook events into an immutable, append-only event
log and maintains a deterministic materialized projection per entity. A single
pure projector (`project`) folds an entity's events in a canonical order; ingest
recomputes the affected entity's projection with that same fold inside the
insert transaction, so any replay of the log reproduces the projection exactly.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone

MAX_SKEW_SECONDS = 300
BUSY_TIMEOUT_SECONDS = 5.0

_TIMESTAMP_RE = re.compile(r"^[0-9]+$")
_SIGNATURE_RE = re.compile(r"^v1=([0-9a-fA-F]{64})$")
_EVENT_TYPES = ("upsert", "delete")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class LedgerError(Exception):
    """Base class for all ledger errors."""


class AuthenticationError(LedgerError):
    """The request could not be authenticated. Nothing was stored."""


class ValidationError(LedgerError):
    """The authenticated event failed schema validation. Nothing was stored."""


class IdempotencyConflict(LedgerError):
    """An event identity was reused with different semantic content."""


@dataclass(frozen=True)
class IngestResult:
    status: str  # "ingested" or "duplicate"
    tenant_id: str
    source: str
    event_id: str


def canonical_json(obj):
    """Serialize to UTF-8-ready canonical JSON: sorted keys, no extra
    whitespace, Unicode preserved, non-finite numbers rejected."""
    try:
        return json.dumps(
            obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
    except ValueError as exc:
        raise ValidationError("non-finite numbers are not allowed") from exc


def fingerprint(obj):
    """SHA-256 hex digest of the canonical JSON form of `obj`."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def _require_str(event, field):
    value = event.get(field)
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{field} must be a non-empty string")
    return value


def _occurred_at_micros(value):
    if not isinstance(value, str):
        raise ValidationError("occurred_at must be an RFC3339 string")
    text = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValidationError("occurred_at is not a valid RFC3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValidationError("occurred_at must include a UTC offset")
    delta = parsed - _EPOCH
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


def validate_event(event):
    """Validate an authenticated, parsed event body.

    Returns a normalized dict of the fields the storage layer needs.
    """
    if not isinstance(event, dict):
        raise ValidationError("event body must be a JSON object")
    normalized = {
        "tenant_id": _require_str(event, "tenant_id"),
        "source": _require_str(event, "source"),
        "event_id": _require_str(event, "event_id"),
        "entity_id": _require_str(event, "entity_id"),
    }
    event_type = event.get("event_type")
    if event_type not in _EVENT_TYPES:
        raise ValidationError("event_type must be 'upsert' or 'delete'")
    normalized["event_type"] = event_type
    normalized["occurred_at"] = _require_str(event, "occurred_at")
    normalized["occurred_at_us"] = _occurred_at_micros(event["occurred_at"])
    source_version = event.get("source_version")
    if source_version is not None and (
        isinstance(source_version, bool) or not isinstance(source_version, int) or source_version < 0
    ):
        raise ValidationError("source_version must be a non-negative integer")
    normalized["source_version"] = source_version
    data = event.get("data")
    if not isinstance(data, dict):
        raise ValidationError("data must be a JSON object")
    normalized["data"] = data
    return normalized


def _sort_key(event):
    return (event["occurred_at_us"], event["event_id"])


def _apply(state, event):
    """Fold one event into the projection state for its entity.

    A projected delete is a sticky tombstone: an upsert encountered while the
    state is a tombstone applies only when both the upsert and the tombstone
    carry a non-null source_version and the upsert's is strictly greater.
    A blocked upsert changes nothing, not even the ordering markers. Deletes
    and non-tombstone updates follow normal (occurred_at, event_id) ordering,
    which the sorted fold provides positionally.
    """
    if state is not None and state["deleted"] and event["event_type"] == "upsert":
        new_version = event["source_version"]
        tombstone_version = state["source_version"]
        if new_version is None or tombstone_version is None or new_version <= tombstone_version:
            return state
    if event["event_type"] == "delete":
        data = None
        deleted = True
    else:
        data = event["data_canonical"]
        deleted = False
    return {
        "deleted": deleted,
        "data": data,
        "occurred_at_us": event["occurred_at_us"],
        "event_id": event["event_id"],
        "source_version": event["source_version"],
    }


def project(events):
    """Fold one entity's events, in canonical (occurred_at, event_id) order,
    into a projection state (or None for an empty log).

    This is the single projector used both by live ingest and by any replay of
    the immutable log, so the two cannot drift.
    """
    state = None
    for event in sorted(events, key=_sort_key):
        state = _apply(state, event)
    return state


_SCHEMA = [
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS events (
        tenant_id TEXT NOT NULL,
        source TEXT NOT NULL,
        event_id TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        event_type TEXT NOT NULL CHECK (event_type IN ('upsert', 'delete')),
        occurred_at TEXT NOT NULL,
        occurred_at_us INTEGER NOT NULL,
        source_version INTEGER,
        data TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        canonical TEXT NOT NULL,
        received_at TEXT NOT NULL,
        PRIMARY KEY (tenant_id, source, event_id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_events_entity
        ON events (tenant_id, source, entity_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS projections (
        tenant_id TEXT NOT NULL,
        source TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        deleted INTEGER NOT NULL,
        data TEXT,
        occurred_at_us INTEGER NOT NULL,
        event_id TEXT NOT NULL,
        source_version INTEGER,
        PRIMARY KEY (tenant_id, source, entity_id)
    )
    """,
]


class Ledger:
    """Authenticated, idempotent event ledger backed by SQLite.

    `secrets` maps tenant_id to that tenant's HMAC secret (bytes); it may be a
    mapping or a callable returning the secret or None. Secrets are never
    persisted. `clock` returns the current Unix time in seconds.
    """

    def __init__(self, db_path, secrets, clock=time.time):
        self._db_path = str(db_path)
        self._secrets = secrets
        self._clock = clock

    # -- setup ------------------------------------------------------------

    def initialize(self):
        """Create the schema if needed. Repeatable; preserves existing data."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            for statement in _SCHEMA:
                conn.execute(statement)
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (1, ?)",
                (self._now_iso(),),
            )
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    # -- ingestion --------------------------------------------------------

    def ingest(self, raw_body, headers):
        """Authenticate, validate, and store one event.

        Returns IngestResult(status="ingested") for a new event or
        status="duplicate" for a semantically identical replay. Raises
        AuthenticationError, ValidationError, or IdempotencyConflict; no
        database mutation happens on any raised error.
        """
        if not isinstance(raw_body, (bytes, bytearray)):
            raise ValidationError("raw_body must be bytes")
        raw_body = bytes(raw_body)
        event = self._authenticate(raw_body, headers)
        normalized = validate_event(event)
        event_fp = fingerprint(event)
        canonical = canonical_json(event)
        data_canonical = canonical_json(normalized["data"])
        identity = (normalized["tenant_id"], normalized["source"], normalized["event_id"])

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            stored = conn.execute(
                "SELECT fingerprint FROM events WHERE tenant_id = ? AND source = ? AND event_id = ?",
                identity,
            ).fetchone()
            if stored is not None:
                conn.execute("ROLLBACK")
                return self._classify_existing(stored[0], event_fp, identity)
            try:
                conn.execute(
                    """
                    INSERT INTO events (tenant_id, source, event_id, entity_id, event_type,
                                        occurred_at, occurred_at_us, source_version, data,
                                        fingerprint, canonical, received_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        *identity,
                        normalized["entity_id"],
                        normalized["event_type"],
                        normalized["occurred_at"],
                        normalized["occurred_at_us"],
                        normalized["source_version"],
                        data_canonical,
                        event_fp,
                        canonical,
                        self._now_iso(),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                # Uniqueness race: another writer inserted this identity between
                # our read and write. Re-read the winner and classify duplicate
                # vs conflict. Any other integrity failure propagates — an
                # unknown SQLite error is never treated as a duplicate.
                conn.execute("ROLLBACK")
                winner = conn.execute(
                    "SELECT fingerprint FROM events WHERE tenant_id = ? AND source = ? AND event_id = ?",
                    identity,
                ).fetchone()
                if winner is None:
                    raise exc
                return self._classify_existing(winner[0], event_fp, identity)
            self._reproject_entity(
                conn, normalized["tenant_id"], normalized["source"], normalized["entity_id"]
            )
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        return IngestResult("ingested", *identity)

    # -- reconciliation ---------------------------------------------------

    def reconcile(self, tenant_id=None, repair=False):
        """Deterministically replay the immutable log with the same projector
        as ingest and report projections that drifted from it.

        Returns one item per drifted, missing, or orphaned projection, sorted
        by (tenant_id, source, entity_id). Each item carries the identity,
        `stored`, `expected`, and `reason` ("missing", "drift", or "orphan").
        With repair=True, only the reported projections are fixed, in the same
        transaction as the comparison; a following dry run returns [].
        """
        where = " WHERE tenant_id = ?" if tenant_id is not None else ""
        params = (tenant_id,) if tenant_id is not None else ()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE" if repair else "BEGIN")
            grouped = {}
            for row in conn.execute(
                "SELECT tenant_id, source, entity_id, event_id, event_type,"
                " occurred_at_us, source_version, data FROM events" + where,
                params,
            ):
                grouped.setdefault(row[:3], []).append(
                    {
                        "event_id": row[3],
                        "event_type": row[4],
                        "occurred_at_us": row[5],
                        "source_version": row[6],
                        "data_canonical": row[7],
                    }
                )
            expected = {key: project(events) for key, events in grouped.items()}
            stored = {}
            for row in conn.execute(
                "SELECT tenant_id, source, entity_id, deleted, data,"
                " occurred_at_us, event_id, source_version FROM projections" + where,
                params,
            ):
                stored[row[:3]] = {
                    "deleted": bool(row[3]),
                    "data": row[4],
                    "occurred_at_us": row[5],
                    "event_id": row[6],
                    "source_version": row[7],
                }
            report = []
            for key in sorted(set(expected) | set(stored)):
                want, have = expected.get(key), stored.get(key)
                if want == have:
                    continue
                reason = "missing" if have is None else ("orphan" if want is None else "drift")
                report.append(
                    {
                        "tenant_id": key[0],
                        "source": key[1],
                        "entity_id": key[2],
                        "stored": self._render_state(have),
                        "expected": self._render_state(want),
                        "reason": reason,
                        "_expected_state": want,
                    }
                )
            if repair:
                for item in report:
                    key = (item["tenant_id"], item["source"], item["entity_id"])
                    state = item["_expected_state"]
                    if state is None:
                        conn.execute(
                            "DELETE FROM projections WHERE tenant_id = ? AND source = ?"
                            " AND entity_id = ?",
                            key,
                        )
                    else:
                        conn.execute(
                            "INSERT OR REPLACE INTO projections (tenant_id, source, entity_id,"
                            " deleted, data, occurred_at_us, event_id, source_version)"
                            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (
                                *key,
                                1 if state["deleted"] else 0,
                                state["data"],
                                state["occurred_at_us"],
                                state["event_id"],
                                state["source_version"],
                            ),
                        )
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        for item in report:
            del item["_expected_state"]
        return report

    @staticmethod
    def _render_state(state):
        if state is None:
            return None
        rendered = dict(state)
        rendered["data"] = None if state["data"] is None else json.loads(state["data"])
        return rendered

    # -- internals --------------------------------------------------------

    @staticmethod
    def _classify_existing(stored_fp, event_fp, identity):
        if stored_fp == event_fp:
            return IngestResult("duplicate", *identity)
        raise IdempotencyConflict(
            "event identity %r was reused with different semantic content" % (identity,)
        )

    def _reproject_entity(self, conn, tenant_id, source, entity_id):
        rows = conn.execute(
            """
            SELECT event_id, event_type, occurred_at_us, source_version, data
            FROM events WHERE tenant_id = ? AND source = ? AND entity_id = ?
            """,
            (tenant_id, source, entity_id),
        ).fetchall()
        events = [
            {
                "event_id": row[0],
                "event_type": row[1],
                "occurred_at_us": row[2],
                "source_version": row[3],
                "data_canonical": row[4],
            }
            for row in rows
        ]
        state = project(events)
        if state is None:
            conn.execute(
                "DELETE FROM projections WHERE tenant_id = ? AND source = ? AND entity_id = ?",
                (tenant_id, source, entity_id),
            )
            return
        conn.execute(
            """
            INSERT OR REPLACE INTO projections
                (tenant_id, source, entity_id, deleted, data, occurred_at_us, event_id, source_version)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tenant_id,
                source,
                entity_id,
                1 if state["deleted"] else 0,
                state["data"],
                state["occurred_at_us"],
                state["event_id"],
                state["source_version"],
            ),
        )

    def _authenticate(self, raw_body, headers):
        normalized = {str(name).lower(): value for name, value in headers.items()}

        ts_raw = normalized.get("x-relay-timestamp")
        if ts_raw is None:
            raise AuthenticationError("missing X-Relay-Timestamp header")
        if not isinstance(ts_raw, str) or not _TIMESTAMP_RE.match(ts_raw):
            raise AuthenticationError("X-Relay-Timestamp must be Unix integer seconds")
        if abs(self._clock() - int(ts_raw)) > MAX_SKEW_SECONDS:
            raise AuthenticationError("timestamp outside the allowed skew window")

        sig_raw = normalized.get("x-relay-signature")
        if sig_raw is None:
            raise AuthenticationError("missing X-Relay-Signature header")
        match = _SIGNATURE_RE.match(sig_raw) if isinstance(sig_raw, str) else None
        if match is None:
            raise AuthenticationError("malformed X-Relay-Signature header")

        # Parse only enough untrusted JSON to resolve the tenant; full schema
        # validation happens after the signature is verified.
        try:
            event = json.loads(raw_body)
        except ValueError as exc:
            raise AuthenticationError("body is not JSON; cannot resolve tenant_id") from exc
        tenant_id = event.get("tenant_id") if isinstance(event, dict) else None
        if not isinstance(tenant_id, str) or not tenant_id:
            raise AuthenticationError("cannot resolve tenant_id")
        secret = self._secrets(tenant_id) if callable(self._secrets) else self._secrets.get(tenant_id)
        if secret is None:
            raise AuthenticationError("unknown tenant")

        message = ts_raw.encode("ascii") + b"." + raw_body
        digest = hmac.new(secret, message, hashlib.sha256).digest()
        if not hmac.compare_digest(bytes.fromhex(match.group(1)), digest):
            raise AuthenticationError("signature mismatch")
        return event

    def _connect(self):
        conn = sqlite3.connect(self._db_path, timeout=BUSY_TIMEOUT_SECONDS, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.Error:
            pass  # WAL is best-effort; some filesystems don't support it
        return conn

    def _now_iso(self):
        return datetime.fromtimestamp(self._clock(), tz=timezone.utc).isoformat()
