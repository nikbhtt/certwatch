"""certwatch scan PATH... [--format text|csv|json|alerts] [--fail-on high]"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from . import report
from .checks import SEVERITY, Policy, check_all
from .inventory import load, utcnow


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="certwatch", description="Inventory TLS certificates you own and flag problems.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan PEM/DER files, folders, or host export JSON")
    s.add_argument("paths", nargs="+")
    s.add_argument("--format", choices=["text", "csv", "json", "alerts"], default="text")
    s.add_argument("--min-severity", choices=SEVERITY, default="medium", help="for --format alerts")
    s.add_argument("--fail-on", choices=SEVERITY, help="exit 1 if any finding is at or above this severity")
    s.add_argument("--warn-days", type=int, default=60)
    s.add_argument("--urgent-days", type=int, default=14)
    s.add_argument("--now", help="evaluate as of this date (YYYY-MM-DD), for reproducible reports")
    s.add_argument("-o", "--output")
    a = ap.parse_args(argv)
    now = datetime.fromisoformat(a.now) if a.now else utcnow()
    certs, errors = load(a.paths)
    for e in errors:
        print(f"certwatch: {e}", file=sys.stderr)
    if not certs and errors:
        return 2
    findings = check_all(certs, now, Policy(warn_days=a.warn_days, urgent_days=a.urgent_days))
    out = {"text": lambda: report.text(certs, findings, now),
           "csv": lambda: report.inventory_csv(certs, now),
           "json": lambda: report.as_json(certs, findings, now),
           "alerts": lambda: report.alert_lines(findings, a.min_severity)}[a.format]()
    if a.output:
        Path(a.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    if a.fail_on and any(SEVERITY.index(f.severity) >= SEVERITY.index(a.fail_on) for f in findings):
        return 1
    return 0
