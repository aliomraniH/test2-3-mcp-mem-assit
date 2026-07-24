"""Tests for reconcile() drift detection/repair and the CLI."""

import json
import os
import sqlite3
import subprocess
import sys
import unittest

from tests.test_ledger import LedgerTestCase, body_of, event_dict, headers_for

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestReconcile(LedgerTestCase):
    def seed(self):
        self.ingest_event(event_dict(event_id="evt-1", entity_id="cust-1",
                                     data={"name": "Alice"}))
        self.ingest_event(event_dict(event_id="evt-2", entity_id="cust-2",
                                     occurred_at="2026-07-24T12:30:00Z",
                                     data={"name": "Bob"}))

    def corrupt(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("UPDATE projections SET data = '{\"name\":\"WRONG\"}' "
                         "WHERE entity_id = 'cust-1'")
            conn.execute("DELETE FROM projections WHERE entity_id = 'cust-2'")
            conn.execute(
                "INSERT INTO projections (tenant_id, source, entity_id, deleted, data,"
                " occurred_at_us, event_id, source_version)"
                " VALUES ('acme', 'crm', 'ghost', 0, '{}', 0, 'evt-x', NULL)")

    def test_clean_ledger_reports_no_drift(self):
        self.seed()
        self.assertEqual(self.ledger.reconcile(), [])

    def test_detects_drift_missing_and_orphan_sorted(self):
        self.seed()
        self.corrupt()
        report = self.ledger.reconcile()
        self.assertEqual(
            [(i["entity_id"], i["reason"]) for i in report],
            [("cust-1", "drift"), ("cust-2", "missing"), ("ghost", "orphan")])
        drift = report[0]
        self.assertEqual(drift["stored"]["data"], {"name": "WRONG"})
        self.assertEqual(drift["expected"]["data"], {"name": "Alice"})
        missing = report[1]
        self.assertIsNone(missing["stored"])
        self.assertEqual(missing["expected"]["data"], {"name": "Bob"})
        orphan = report[2]
        self.assertIsNone(orphan["expected"])
        # Report is sorted by (tenant_id, source, entity_id).
        keys = [(i["tenant_id"], i["source"], i["entity_id"]) for i in report]
        self.assertEqual(keys, sorted(keys))

    def test_repair_fixes_only_reported_and_second_dry_run_is_empty(self):
        self.seed()
        self.corrupt()
        untouched_before = self.query(
            "SELECT * FROM projections WHERE entity_id = 'cust-1'")
        report = self.ledger.reconcile(repair=True)
        self.assertEqual(len(report), 3)
        self.assertEqual(self.ledger.reconcile(), [])
        deleted, data, event_id, _ = self.projection(entity="cust-1")
        self.assertEqual(json.loads(data), {"name": "Alice"})
        self.assertEqual(self.projection(entity="ghost"), None)
        self.assertEqual(json.loads(self.projection(entity="cust-2")[1]), {"name": "Bob"})

    def test_tenant_filter(self):
        self.seed()
        self.corrupt()
        report = self.ledger.reconcile(tenant_id="someone-else")
        self.assertEqual(report, [])
        report = self.ledger.reconcile(tenant_id="acme")
        self.assertEqual(len(report), 3)

    def test_replay_uses_same_projector_as_ingest(self):
        # Tombstone policy must hold identically under replay: wipe the
        # projections table and let repair rebuild it from the log.
        self.ingest_event(event_dict(event_id="evt-1", occurred_at="2026-07-24T10:00:00Z",
                                     source_version=1, data={"name": "A"}))
        self.ingest_event(event_dict(event_id="evt-2", event_type="delete",
                                     occurred_at="2026-07-24T11:00:00Z",
                                     source_version=2, data={}))
        self.ingest_event(event_dict(event_id="evt-3", occurred_at="2026-07-24T12:00:00Z",
                                     source_version=2, data={"name": "blocked"}))
        live = self.projection()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("DELETE FROM projections")
        self.ledger.reconcile(repair=True)
        self.assertEqual(self.projection(), live)
        self.assertEqual(self.projection()[0], 1)  # still a tombstone


class TestReconcileCli(LedgerTestCase):
    def run_cli(self, *extra):
        return subprocess.run(
            [sys.executable, "-m", "relay_ledger", "reconcile", "--db", self.db_path, *extra],
            capture_output=True, text=True, cwd=REPO_ROOT)

    def test_exit_codes_and_jsonl_output(self):
        self.ingest_event()
        clean = self.run_cli()
        self.assertEqual(clean.returncode, 0)
        self.assertEqual(clean.stdout, "")

        with sqlite3.connect(self.db_path) as conn:
            conn.execute("UPDATE projections SET data = '{\"name\":\"WRONG\"}'")

        drifted = self.run_cli()
        self.assertEqual(drifted.returncode, 2)
        lines = [json.loads(line) for line in drifted.stdout.splitlines()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["reason"], "drift")

        repaired = self.run_cli("--repair")
        self.assertEqual(repaired.returncode, 0)
        self.assertEqual(len(repaired.stdout.splitlines()), 1)

        clean_again = self.run_cli()
        self.assertEqual(clean_again.returncode, 0)
        self.assertEqual(clean_again.stdout, "")


if __name__ == "__main__":
    unittest.main()
