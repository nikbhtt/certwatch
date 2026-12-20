"""Load certificates from PEM/DER files, folders and host exports, and describe each one."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

CERT_SUFFIXES = {".pem", ".crt", ".cer", ".der", ".cert"}
_PEM = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)

# signature algorithm OIDs that use a broken hash
WEAK_SIG_OIDS = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10040.4.3": "dsa-with-sha1",
    "1.3.14.3.2.29": "sha1WithRSA (legacy OID)",
}


@dataclass
class CertInfo:
    source: str                    # file path (and index in a bundle) or host:port
    position: int                  # 0 = first cert in the file/chain (the leaf for hosts)
    subject_cn: str
    issuer_cn: str
    sans: list[str]
    serial: str
    not_before: datetime
    not_after: datetime
    key_type: str
    key_bits: int
    sig_oid: str
    sig_name: str
    is_ca: bool
    self_signed: bool
    fingerprint: str
    hostname: Optional[str] = None  # for host exports: the name the cert is served for
    notes: list[str] = field(default_factory=list)

    def days_left(self, now: datetime) -> int:
        return (self.not_after - now).days


def _cn(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else ""


def _key(cert: x509.Certificate) -> tuple[str, int]:
    pk = cert.public_key()
    if isinstance(pk, rsa.RSAPublicKey):
        return "RSA", pk.key_size
    if isinstance(pk, ec.EllipticCurvePublicKey):
        return f"EC {pk.curve.name}", pk.key_size
    if isinstance(pk, dsa.DSAPublicKey):
        return "DSA", pk.key_size
    if isinstance(pk, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pk, ed448.Ed448PublicKey):
        return "Ed448", 456
    return type(pk).__name__, 0


def describe(cert: x509.Certificate, source: str, position: int, hostname: Optional[str] = None) -> CertInfo:
    try:
        sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        names = sans.get_values_for_type(x509.DNSName) + [str(ip) for ip in sans.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        names = []
    try:
        is_ca = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    oid = cert.signature_algorithm_oid.dotted_string
    name = WEAK_SIG_OIDS.get(oid) or getattr(cert.signature_algorithm_oid, "_name", oid)
    key_type, bits = _key(cert)
    return CertInfo(
        source=source, position=position, subject_cn=_cn(cert.subject), issuer_cn=_cn(cert.issuer),
        sans=names, serial=format(cert.serial_number, "x"),
        not_before=cert.not_valid_before_utc.replace(tzinfo=None),
        not_after=cert.not_valid_after_utc.replace(tzinfo=None),
        key_type=key_type, key_bits=bits, sig_oid=oid, sig_name=name, is_ca=is_ca,
        self_signed=cert.issuer == cert.subject,
        fingerprint=cert.fingerprint(hashes.SHA256()).hex(), hostname=hostname)


def parse_blob(data: bytes, source: str, hostname: Optional[str] = None) -> list[CertInfo]:
    blocks = _PEM.findall(data)
    if blocks:
        return [describe(x509.load_pem_x509_certificate(b), f"{source}#{i}" if len(blocks) > 1 else source, i, hostname)
                for i, b in enumerate(blocks)]
    return [describe(x509.load_der_x509_certificate(data), source, 0, hostname)]


def load_host_export(path: Path) -> list[CertInfo]:
    """JSON list of {"host": ..., "port": 443, "chain_pem": "..."} captured from servers you own."""
    out = []
    for entry in json.loads(path.read_text(encoding="utf-8")):
        host, port = entry["host"], entry.get("port", 443)
        out += parse_blob(entry["chain_pem"].encode(), f"{host}:{port}", hostname=host)
    return out


def load(paths: list[str | Path]) -> tuple[list[CertInfo], list[str]]:
    """Returns (certificates, errors). Unreadable files are reported, not fatal."""
    certs, errors = [], []
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.suffix.lower() in CERT_SUFFIXES | {".json"})
        elif p.exists():
            files.append(p)
        else:
            errors.append(f"{p}: not found")
    for f in files:
        try:
            if f.suffix.lower() == ".json":
                certs += load_host_export(f)
            else:
                certs += parse_blob(f.read_bytes(), str(f))
        except (ValueError, KeyError, TypeError) as e:
            errors.append(f"{f}: {e.__class__.__name__}: {e}")
    return certs, errors


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)
