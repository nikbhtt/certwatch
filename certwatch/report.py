"""Text, CSV, JSON and Markdown output."""
from __future__ import annotations

import csv
import io
import json
from collections import Counter
from dataclasses import asdict
from datetime import datetime

from .checks import SEVERITY, Finding
from .inventory import CertInfo


def counts(findings: list[Finding]) -> dict[str, int]:
    c = Counter(f.severity for f in findings)
    return {s: c.get(s, 0) for s in reversed(SEVERITY)}


def text(certs: list[CertInfo], findings: list[Finding], now: datetime) -> str:
    c = counts(findings)
    lines = [f"{len(certs)} certificates. Findings: " + ", ".join(f"{v} {k}" for k, v in c.items() if v) + "."
             if findings else f"{len(certs)} certificates. No findings."]
    for f in findings:
        lines.append(f"  {f.severity.upper():<8} {f.check:<15} {f.subject:<34} {f.detail}  [{f.source}]")
    soon = sorted((x for x in certs if not x.is_ca), key=lambda x: x.not_after)[:5]
    if soon:
        lines += ["", "Next to expire:"]
        lines += [f"  {x.not_after:%Y-%m-%d} ({x.days_left(now):>4} days)  {x.subject_cn or '-':<34} {x.source}" for x in soon]
    return "\n".join(lines) + "\n"


def inventory_csv(certs: list[CertInfo], now: datetime) -> str:
    buf = io.StringIO()
    cols = ["source", "position", "subject_cn", "sans", "issuer_cn", "not_before", "not_after", "days_left",
            "key_type", "key_bits", "sig_name", "is_ca", "self_signed", "serial", "fingerprint"]
    w = csv.DictWriter(buf, fieldnames=cols, lineterminator="\n")
    w.writeheader()
    for c in sorted(certs, key=lambda x: x.not_after):
        d = asdict(c)
        d["sans"] = ";".join(c.sans)
        d["days_left"] = c.days_left(now)
        d["not_before"], d["not_after"] = f"{c.not_before:%Y-%m-%d}", f"{c.not_after:%Y-%m-%d}"
        w.writerow({k: d[k] for k in cols})
    return buf.getvalue()


def as_json(certs: list[CertInfo], findings: list[Finding], now: datetime) -> str:
    return json.dumps({
        "generated": now.isoformat(timespec="seconds"), "certificates": len(certs), "counts": counts(findings),
        "findings": [asdict(f) for f in findings],
        "inventory": [{**asdict(c), "not_before": c.not_before.isoformat(), "not_after": c.not_after.isoformat(),
                       "days_left": c.days_left(now)} for c in certs],
    }, indent=2)


def alert_lines(findings: list[Finding], min_severity: str) -> str:
    """One line per finding at or above min_severity, for chat or email alerts."""
    lvl = SEVERITY.index(min_severity)
    rows = [f for f in findings if SEVERITY.index(f.severity) >= lvl]
    return "".join(f"[{f.severity.upper()}] {f.subject}: {f.detail} ({f.source}). Fix: {f.fix}\n" for f in rows)
