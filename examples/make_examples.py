"""Create a fictional certificate folder and host export under examples/out/ (dates relative to today)."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from certwatch.testcerts import make_cert, pem, with_sha1_signature_oid, write  # noqa: E402

OUT = Path(__file__).with_name("out")


def main(now: datetime | None = None, out: Path = OUT) -> Path:
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    ca, ca_key = make_cert("Shopfront Internal CA", now=now, days_valid=3650, ca=True, starts_in_days=-400)
    def leaf(cn, **kw):
        return make_cert(cn, now=now, issuer=(ca, ca_key), **kw)[0]
    write(out / "certs" / "internal-ca.pem", pem(ca))
    write(out / "certs" / "www.pem", pem(leaf("www.shopfront.example", sans=["www.shopfront.example", "shopfront.example"], days_valid=90, starts_in_days=-80)))
    write(out / "certs" / "api.pem", pem(leaf("api.shopfront.example", sans=["api.shopfront.example"], days_valid=90, starts_in_days=-40)))
    old = leaf("legacy.shopfront.example", sans=["legacy.shopfront.example"], days_valid=365, starts_in_days=-380)
    write(out / "certs" / "legacy.pem", pem(old))
    write(out / "certs" / "vpn.crt", pem(leaf("vpn.shopfront.example", sans=["vpn.shopfront.example"], rsa_bits=1024, days_valid=200, starts_in_days=-10)))
    write(out / "certs" / "printer.der", with_sha1_signature_oid(leaf("printer.office.shopfront.example", days_valid=1825, starts_in_days=-100)))
    selfs, _ = make_cert("grafana.internal", now=now, sans=["grafana.internal"], rsa_bits=None, days_valid=365, starts_in_days=-30)
    write(out / "certs" / "grafana.pem", pem(selfs))
    wild = leaf("*.shop.shopfront.example", sans=["*.shop.shopfront.example"], rsa_bits=None, days_valid=90, starts_in_days=-5)
    write(out / "certs" / "wildcard.pem", pem(wild))
    hosts = [
        {"host": "checkout.shop.shopfront.example", "port": 443, "chain_pem": (pem(wild) + pem(ca)).decode()},
        {"host": "status.shopfront.example", "port": 443, "chain_pem": (pem(wild) + pem(ca)).decode()},
    ]
    write(out / "hosts.json", json.dumps(hosts, indent=2).encode())
    return out


if __name__ == "__main__":
    print(main())
