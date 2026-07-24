"""Relay Ledger command-line interface.

`python -m relay_ledger reconcile --db PATH [--tenant TENANT] [--repair]`
prints one JSON object per drifted/missing/orphaned projection (JSON Lines)
and exits 0 when there is no drift, 2 when drift is found without repair,
and 0 after a successful repair.
"""

import argparse
import json
import sys

from relay_ledger.ledger import Ledger


def main(argv=None):
    parser = argparse.ArgumentParser(prog="relay_ledger")
    subparsers = parser.add_subparsers(dest="command", required=True)
    reconcile = subparsers.add_parser(
        "reconcile", help="replay the event log and report projection drift"
    )
    reconcile.add_argument("--db", required=True, help="path to the ledger SQLite database")
    reconcile.add_argument("--tenant", default=None, help="limit reconciliation to one tenant")
    reconcile.add_argument("--repair", action="store_true", help="fix the reported projections")
    args = parser.parse_args(argv)

    ledger = Ledger(args.db, secrets={})
    report = ledger.reconcile(tenant_id=args.tenant, repair=args.repair)
    for item in report:
        print(json.dumps(item, sort_keys=True, ensure_ascii=False))
    if not report or args.repair:
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
