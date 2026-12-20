"""Findings for each certificate. Thresholds come from Policy."""
from __future__ import annotations

import fnmatch
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime

from .inventory import WEAK_SIG_OIDS, CertInfo

SEVERITY = ["info", "low", "medium", "high", "critical"]


@dataclass
class Policy:
    warn_days: int = 60          # medium below this
    urgent_days: int = 14        # high below this
    min_rsa_bits: int = 2048
    min_ec_bits: int = 256
    max_leaf_validity_days: int = 398   # CA/Browser Forum limit for public TLS certificates


@dataclass
class Finding:
    severity: str
    check: str
    source: str
    subject: str
    detail: str
    fix: str


def host_matches(hostname: str, names: list[str]) -> bool:
    h = hostname.lower().rstrip(".")
    for n in names:
        n = n.lower().rstrip(".")
        if n == h:
            return True
        # a wildcard covers exactly one label: *.example.com matches a.example.com, not a.b.example.com
        if n.startswith("*.") and h.count(".") == n.count(".") and fnmatch.fnmatchcase(h, n):
            return True
    return False


def check_cert(c: CertInfo, now: datetime, p: Policy) -> list[Finding]:
    out: list[Finding] = []
    subj = c.subject_cn or (c.sans[0] if c.sans else c.fingerprint[:16])

    def add(sev, check, detail, fix):
        out.append(Finding(sev, check, c.source, subj, detail, fix))

    left = c.days_left(now)
    if left < 0:
        add("critical", "expired", f"expired {-left} days ago ({c.not_after:%Y-%m-%d})", "renew and redeploy now")
    elif left < p.urgent_days:
        add("high", "expiring", f"expires in {left} days ({c.not_after:%Y-%m-%d})", "renew this week")
    elif left < p.warn_days:
        add("medium", "expiring", f"expires in {left} days ({c.not_after:%Y-%m-%d})", "schedule renewal")
    if c.not_before > now:
        add("medium", "not-yet-valid", f"valid only from {c.not_before:%Y-%m-%d}", "check the issuing clock or wait before deploying")

    if c.key_type == "RSA" and c.key_bits < p.min_rsa_bits:
        add("high", "weak-key", f"RSA {c.key_bits}-bit key", f"reissue with RSA {p.min_rsa_bits}+ or ECDSA P-256")
    elif c.key_type.startswith("EC") and c.key_bits < p.min_ec_bits:
        add("high", "weak-key", f"{c.key_type} ({c.key_bits}-bit)", "reissue with P-256 or stronger")
    elif c.key_type == "DSA":
        add("high", "weak-key", "DSA key", "reissue with RSA 2048+ or ECDSA")

    if c.sig_oid in WEAK_SIG_OIDS and not (c.self_signed and c.is_ca):
        sev = "critical" if "md5" in WEAK_SIG_OIDS[c.sig_oid].lower() else "high"
        add(sev, "weak-signature", f"signed with {WEAK_SIG_OIDS[c.sig_oid]}", "reissue with a SHA-256 signature")

    if not c.is_ca:
        if not c.sans:
            add("medium", "missing-san", "no Subject Alternative Name; browsers ignore the CN",
                "reissue with the host names in the SAN extension")
        validity = (c.not_after - c.not_before).days
        if validity > p.max_leaf_validity_days and not c.self_signed:
            add("low", "long-validity", f"valid for {validity} days (public CAs stop at {p.max_leaf_validity_days})",
                "fine for a private CA; for public TLS, reissue with a shorter lifetime")
        if c.self_signed:
            add("medium", "self-signed", "self-signed leaf certificate", "use a certificate from your CA so clients can verify it")
        wild = [n for n in c.sans if n.startswith("*.")]
        if wild:
            add("info", "wildcard", f"wildcard names: {', '.join(wild)}", "keep the private key on as few servers as possible")
        if c.hostname and c.position == 0 and not host_matches(c.hostname, c.sans):
            add("high", "name-mismatch", f"served for {c.hostname} but covers {', '.join(c.sans) or 'no SANs'}",
                "add the host name to the certificate or serve the right one")
    return out


def check_all(certs: list[CertInfo], now: datetime, policy: Policy | None = None) -> list[Finding]:
    policy = policy or Policy()
    findings, seen = [], set()
    for c in certs:
        for f in check_cert(c, now, policy):
            # per-certificate notes (wildcard) are reported once, not once per copy
            if f.check == "wildcard":
                if c.fingerprint in seen:
                    continue
                seen.add(c.fingerprint)
            findings.append(f)
    # the same certificate stored in more than one place makes renewals easy to miss
    where = defaultdict(list)
    for c in certs:
        if not c.is_ca:
            where[c.fingerprint].append(c.source)
    for fp, sources in where.items():
        if len(set(sources)) > 1:
            c = next(x for x in certs if x.fingerprint == fp)
            findings.append(Finding("low", "duplicate", sources[0], c.subject_cn or fp[:16],
                                    f"same certificate in {len(set(sources))} places: {', '.join(sorted(set(sources)))}",
                                    "renew every copy together"))
    findings.sort(key=lambda f: (-SEVERITY.index(f.severity), f.check, f.source))
    return findings
