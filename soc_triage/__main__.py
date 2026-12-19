import argparse
import json
import sqlite3
import sys
from pathlib import Path

from .core import Store


def main(argv=None):
    parser = argparse.ArgumentParser(description="SOC Triage: local synthetic-log triage")
    parser.add_argument("--db", default="soc-triage.sqlite3", help="SQLite path")
    commands = parser.add_subparsers(dest="command", required=True)
    ingest = commands.add_parser("ingest", help="Validate and import JSON Lines")
    ingest.add_argument("path", type=Path)
    commands.add_parser("scan", help="Run deterministic defensive rules")
    commands.add_parser("timeline", help="Show chronological alert timeline")
    review = commands.add_parser("review", help="Record analyst status and note")
    review.add_argument("alert")
    review.add_argument("--analyst", required=True)
    review.add_argument("--status", required=True, choices=["acknowledged", "false_positive", "resolved"])
    review.add_argument("--note", required=True)
    export = commands.add_parser("export", help="Export events, alerts and review log as JSON")
    export.add_argument("path", type=Path, help="New output path (will not overwrite)")
    args = parser.parse_args(argv)
    try:
        with Store(args.db) as store:
            if args.command == "ingest":
                print(json.dumps(store.ingest(args.path)))
            elif args.command == "scan":
                print(json.dumps(store.scan()))
            elif args.command == "timeline":
                print("UTC time                     Severity Status          Alert ID      Finding")
                alerts = store.report()["alerts"]
                for alert in alerts:
                    print(f"{alert['started_at']:28} {alert['severity']:8} {alert['status']:15} {alert['id'][:12]}  {alert['title']}")
                print(f"{len(alerts)} alert(s). Findings are hypotheses requiring analyst review.")
            elif args.command == "review":
                print(json.dumps({"reviewed": store.review(args.alert, args.analyst, args.status, args.note)}))
            elif args.command == "export":
                with args.path.open("x", encoding="utf-8") as file:
                    json.dump(store.report(), file, indent=2, ensure_ascii=False)
                print(f"Report written to {args.path}")
        return 0
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
