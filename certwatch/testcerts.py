"""Build throwaway certificates for tests and the example. Never use these keys for anything real."""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

_SHA256_RSA = bytes.fromhex("2a864886f70d01010b")   # 1.2.840.113549.1.1.11
_SHA1_RSA = bytes.fromhex("2a864886f70d010105")     # 1.2.840.113549.1.1.5


def make_cert(cn: str, *, now: datetime, days_valid: int = 90, starts_in_days: int = -1,
              sans: Optional[list[str]] = None, rsa_bits: Optional[int] = 2048, ca: bool = False,
              issuer: Optional[tuple] = None) -> tuple[x509.Certificate, object]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits) if rsa_bits \
        else ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer_cert, issuer_key = issuer if issuer else (None, key)
    start = now + timedelta(days=starts_in_days)
    b = (x509.CertificateBuilder().subject_name(name)
         .issuer_name(issuer_cert.subject if issuer_cert else name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(start).not_valid_after(start + timedelta(days=days_valid))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    return b.sign(issuer_key, hashes.SHA256()), key


def pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def with_sha1_signature_oid(cert: x509.Certificate) -> bytes:
    """Return DER with the signature algorithm relabelled as sha1WithRSA.

    Current OpenSSL builds refuse to sign with SHA-1, but old certificates still
    exist in the wild; relabelling lets the parser see one. The signature itself
    no longer verifies, which does not matter for an inventory.
    """
    der = cert.public_bytes(serialization.Encoding.DER)
    assert der.count(_SHA256_RSA) == 2
    return der.replace(_SHA256_RSA, _SHA1_RSA)


def write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path
