import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
import unittest

from relay_ledger import (
    AuthenticationError,
    IdempotencyConflict,
    Ledger,
    ValidationError,
)

NOW = 1_753_000_000
SECRETS = {"acme": b"acme-secret", "globex": b"globex-secret"}


def sign(body, ts=NOW, secret=SECRETS["acme"], upper=False):
    digest = hmac.new(secret, str(ts).encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
    return "v1=" + (digest.upper() if upper else digest)


def headers_for(body, ts=NOW, secret=SECRETS["acme"], **overrides):
    headers = {
        "X-Relay-Timestamp": str(ts),
        "X-Relay-Signature": sign(body, ts, secret),
    }
    headers.update(overrides)
    return headers


def event_dict(**overrides):
    event = {
        "tenant_id": "acme",
        "source": "crm",
        "event_id": "evt-001",
        "entity_id": "cust-1",
        "event_type": "upsert",
        "occurred_at": "2026-07-24T12:00:00Z",
        "source_version": 1,
        "data": {"name": "Alice"},
    }
    event.update(overrides)
    return event


def body_of(event, **dump_kwargs):
    return json.dumps(event, **dump_kwargs).encode("utf-8")


class LedgerTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "ledger.db")
        self.ledger = Ledger(self.db_path, SECRETS, clock=lambda: NOW)
        self.ledger.initialize()

    def ingest_event(self, event=None, **kwargs):
        event = event or event_dict()
        body = body_of(event)
        return self.ledger.ingest(body, headers_for(body, **kwargs))

    def query(self, sql, params=()):
        with sqlite3.connect(self.db_path) as conn:
            return conn.execute(sql, params).fetchall()

    def event_count(self):
        return self.query("SELECT COUNT(*) FROM events")[0][0]

    def projection(self, tenant="acme", source="crm", entity="cust-1"):
        rows = self.query(
            "SELECT deleted, data, event_id, source_version FROM projections "
            "WHERE tenant_id = ? AND source = ? AND entity_id = ?",
            (tenant, source, entity),
        )
        return rows[0] if rows else None


class TestAuthentication(LedgerTestCase):
    def test_valid_ingest(self):
        result = self.ingest_event()
        self.assertEqual(result.status, "ingested")
        self.assertEqual(self.event_count(), 1)
        deleted, data, event_id, version = self.projection()
        self.assertEqual((deleted, event_id, version), (0, "evt-001", 1))
        self.assertEqual(json.loads(data), {"name": "Alice"})

    def test_headers_case_insensitive(self):
        body = body_of(event_dict())
        headers = {
            "x-relay-timestamp": str(NOW),
            "X-RELAY-SIGNATURE": sign(body),
        }
        self.assertEqual(self.ledger.ingest(body, headers).status, "ingested")

    def test_uppercase_hex_signature_accepted(self):
        body = body_of(event_dict())
        headers = {"X-Relay-Timestamp": str(NOW), "X-Relay-Signature": sign(body, upper=True)}
        self.assertEqual(self.ledger.ingest(body, headers).status, "ingested")

    def test_missing_headers_rejected(self):
        body = body_of(event_dict())
        for missing in ("X-Relay-Timestamp", "X-Relay-Signature"):
            headers = headers_for(body)
            del headers[missing]
            with self.assertRaises(AuthenticationError):
                self.ledger.ingest(body, headers)
        self.assertEqual(self.event_count(), 0)

    def test_bad_signature_rejected_without_mutation(self):
        body = body_of(event_dict())
        headers = headers_for(body, **{"X-Relay-Signature": "v1=" + "0" * 64})
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(body, headers)
        self.assertEqual(self.event_count(), 0)
        self.assertIsNone(self.projection())

    def test_malformed_signature_scheme_rejected(self):
        body = body_of(event_dict())
        for bad in ("v2=" + "a" * 64, "a" * 64, "v1=" + "a" * 63, "v1=" + "g" * 64):
            with self.assertRaises(AuthenticationError):
                self.ledger.ingest(body, headers_for(body, **{"X-Relay-Signature": bad}))

    def test_signature_covers_exact_bytes_not_reserialized_json(self):
        event = event_dict()
        spaced = body_of(event, indent=2)
        self.assertEqual(self.ledger.ingest(spaced, headers_for(spaced)).status, "ingested")
        compact = body_of(event, separators=(",", ":"))
        self.assertNotEqual(spaced, compact)
        # A signature computed over one byte form does not validate another.
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(compact, headers_for(spaced))

    def test_timestamp_skew_inclusive_boundaries(self):
        for delta in (-300, 300, 0):
            event = event_dict(event_id=f"evt-skew-{delta}")
            body = body_of(event)
            result = self.ledger.ingest(body, headers_for(body, ts=NOW + delta))
            self.assertEqual(result.status, "ingested")
        for delta in (-301, 301):
            body = body_of(event_dict(event_id=f"evt-bad-{delta}"))
            with self.assertRaises(AuthenticationError):
                self.ledger.ingest(body, headers_for(body, ts=NOW + delta))

    def test_non_integer_timestamp_rejected(self):
        body = body_of(event_dict())
        for bad in ("12.5", "-5", " 100", "abc", ""):
            headers = {"X-Relay-Timestamp": bad, "X-Relay-Signature": sign(body)}
            with self.assertRaises(AuthenticationError):
                self.ledger.ingest(body, headers)

    def test_unknown_tenant_rejected(self):
        event = event_dict(tenant_id="intruder")
        body = body_of(event)
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(body, headers_for(body))


class TestIdempotency(LedgerTestCase):
    def test_byte_different_same_semantics_is_duplicate(self):
        self.ingest_event()
        # Different key order, extra whitespace, escaped unicode: same semantics.
        reordered = (
            b'{ "data": {"name": "Alice"}, "source_version": 1,'
            b' "occurred_at": "2026-07-24T12:00:00Z", "event_type": "upsert",'
            b' "entity_id": "cust-1", "event_id": "evt-001", "source": "crm",'
            b' "tenant_id": "acme" }'
        )
        result = self.ledger.ingest(reordered, headers_for(reordered))
        self.assertEqual(result.status, "duplicate")
        self.assertEqual(self.event_count(), 1)

    def test_unicode_escape_variants_are_duplicates(self):
        event = event_dict(data={"name": "Zoë"})
        body = body_of(event, ensure_ascii=False)
        escaped = body_of(event, ensure_ascii=True)
        self.assertNotEqual(body, escaped)
        self.assertEqual(self.ledger.ingest(body, headers_for(body)).status, "ingested")
        self.assertEqual(self.ledger.ingest(escaped, headers_for(escaped)).status, "duplicate")

    def test_identity_reuse_with_different_content_conflicts(self):
        self.ingest_event()
        altered = event_dict(data={"name": "Mallory"})
        body = body_of(altered)
        with self.assertRaises(IdempotencyConflict):
            self.ledger.ingest(body, headers_for(body))
        self.assertEqual(self.event_count(), 1)
        deleted, data, event_id, _ = self.projection()
        self.assertEqual(json.loads(data), {"name": "Alice"})


class TestValidation(LedgerTestCase):
    def assert_rejected(self, event, exc=ValidationError):
        body = body_of(event)
        with self.assertRaises(exc):
            self.ledger.ingest(body, headers_for(body))
        self.assertEqual(self.event_count(), 0)

    def test_bad_event_type(self):
        self.assert_rejected(event_dict(event_type="patch"))

    def test_negative_and_bool_source_version(self):
        self.assert_rejected(event_dict(source_version=-1))
        self.assert_rejected(event_dict(source_version=True))

    def test_data_must_be_object(self):
        self.assert_rejected(event_dict(data=[1, 2]))

    def test_occurred_at_requires_offset(self):
        self.assert_rejected(event_dict(occurred_at="2026-07-24T12:00:00"))
        self.assert_rejected(event_dict(occurred_at="not-a-date"))

    def test_non_finite_numbers_rejected(self):
        event = event_dict()
        event["data"] = {"x": float("nan")}
        body = json.dumps(event).encode()  # stdlib emits NaN literal
        with self.assertRaises(ValidationError):
            self.ledger.ingest(body, headers_for(body))
        self.assertEqual(self.event_count(), 0)

    def test_missing_required_field(self):
        event = event_dict()
        del event["entity_id"]
        self.assert_rejected(event)


class TestProjection(LedgerTestCase):
    def test_late_event_does_not_regress_projection(self):
        self.ingest_event(event_dict(event_id="evt-2", occurred_at="2026-07-24T12:05:00Z",
                                     data={"name": "Alice v2"}))
        self.ingest_event(event_dict(event_id="evt-1", occurred_at="2026-07-24T12:00:00Z",
                                     data={"name": "Alice v1"}))
        self.assertEqual(self.event_count(), 2)
        _, data, event_id, _ = self.projection()
        self.assertEqual(event_id, "evt-2")
        self.assertEqual(json.loads(data), {"name": "Alice v2"})

    def test_tie_broken_by_larger_event_id(self):
        same_time = "2026-07-24T12:00:00Z"
        self.ingest_event(event_dict(event_id="evt-b", occurred_at=same_time, data={"v": "b"}))
        self.ingest_event(event_dict(event_id="evt-a", occurred_at=same_time, data={"v": "a"}))
        _, data, event_id, _ = self.projection()
        self.assertEqual(event_id, "evt-b")
        self.assertEqual(json.loads(data), {"v": "b"})

    def test_delete_produces_tombstone(self):
        self.ingest_event()
        self.ingest_event(event_dict(event_id="evt-del", event_type="delete",
                                     occurred_at="2026-07-24T13:00:00Z", data={}))
        deleted, data, event_id, _ = self.projection()
        self.assertEqual((deleted, data, event_id), (1, None, "evt-del"))

    def test_offset_equivalence_in_ordering(self):
        # +02:00 offset: same instant expressed differently orders identically.
        self.ingest_event(event_dict(event_id="evt-1", occurred_at="2026-07-24T14:00:00+02:00",
                                     data={"v": 1}))
        self.ingest_event(event_dict(event_id="evt-0", occurred_at="2026-07-24T11:59:59Z",
                                     data={"v": 0}))
        _, data, event_id, _ = self.projection()
        self.assertEqual(event_id, "evt-1")


class TestIsolation(LedgerTestCase):
    def test_tenant_source_entity_isolation(self):
        self.ingest_event(event_dict())
        globex = event_dict(tenant_id="globex", data={"name": "G"})
        body = body_of(globex)
        self.ledger.ingest(body, headers_for(body, secret=SECRETS["globex"]))
        self.ingest_event(event_dict(source="billing", data={"name": "B"}))
        self.assertEqual(self.event_count(), 3)
        self.assertEqual(json.loads(self.projection("acme", "crm")[1]), {"name": "Alice"})
        self.assertEqual(json.loads(self.projection("globex", "crm")[1]), {"name": "G"})
        self.assertEqual(json.loads(self.projection("acme", "billing")[1]), {"name": "B"})


class TestInitialize(LedgerTestCase):
    def test_initialize_is_repeatable_and_preserves_data(self):
        self.ingest_event()
        self.ledger.initialize()
        self.ledger.initialize()
        self.assertEqual(self.event_count(), 1)
        self.assertIsNotNone(self.projection())


if __name__ == "__main__":
    unittest.main()
