# certwatch

Keep a list of the TLS certificates you own and find the ones that will hurt you: expiring soon, already expired, weak keys, SHA-1 signatures, missing SANs, served on the wrong host name, or copied to several places so one copy gets forgotten at renewal time.

It reads certificate files and folders (PEM, DER, bundles) and host exports you captured from your own servers. It never connects to anything by itself, so it is safe to run in CI or on an air-gapped box.

## Install

```bash
pip install -e ".[dev]"
```

Python 3.10+ and `cryptography`.

## Quick start

```bash
python examples/make_examples.py          # writes a fictional cert folder to examples/out/
certwatch scan examples/out
```

Output for the example (dates are relative to the day you run it; this run used `--now 2026-12-20`):

```
12 certificates. Findings: 1 critical, 4 high, 3 medium, 2 low, 1 info.
  CRITICAL expired         legacy.shopfront.example           expired 15 days ago (2026-12-05)  [examples/out/certs/legacy.pem]
  HIGH     expiring        www.shopfront.example              expires in 10 days (2026-12-30)  [examples/out/certs/www.pem]
  HIGH     name-mismatch   *.shop.shopfront.example           served for status.shopfront.example but covers *.shop.shopfront.example  [status.shopfront.example:443#0]
  HIGH     weak-key        vpn.shopfront.example              RSA 1024-bit key  [examples/out/certs/vpn.crt]
  HIGH     weak-signature  printer.office.shopfront.example   signed with sha1WithRSAEncryption  [examples/out/certs/printer.der]
  MEDIUM   expiring        api.shopfront.example              expires in 50 days (2027-02-08)  [examples/out/certs/api.pem]
  MEDIUM   missing-san     printer.office.shopfront.example   no Subject Alternative Name; browsers ignore the CN  [examples/out/certs/printer.der]
  MEDIUM   self-signed     grafana.internal                   self-signed leaf certificate  [examples/out/certs/grafana.pem]
  LOW      duplicate       *.shop.shopfront.example           same certificate in 3 places: ...
  LOW      long-validity   printer.office.shopfront.example   valid for 1825 days (public CAs stop at 398)  [examples/out/certs/printer.der]
  INFO     wildcard        *.shop.shopfront.example           wildcard names: *.shop.shopfront.example  [examples/out/certs/wildcard.pem]
```

## Usage

```bash
certwatch scan PATH [PATH ...]
    --format text|csv|json|alerts   # csv = full inventory, alerts = one line per finding for chat/email
    --min-severity medium           # threshold for --format alerts
    --fail-on high                  # exit 1 if any finding is at or above this level (for CI and cron)
    --warn-days 60 --urgent-days 14 # expiry thresholds
    --now 2026-12-20                # evaluate as of a date, for reproducible reports
    -o report.json
```

Exit codes: `0` ok, `1` a finding hit `--fail-on`, `2` nothing could be read.

A nightly cron that posts to chat only when something is wrong:

```bash
certwatch scan /etc/ssl/mycerts hosts.json --format alerts --min-severity high > alerts.txt || true
test -s alerts.txt && post-to-chat < alerts.txt
```

### Host exports

To check what a server actually serves, capture its chain yourself (for example with `openssl s_client -showcerts`) and save a JSON list:

```json
[{"host": "status.example.com", "port": 443, "chain_pem": "-----BEGIN CERTIFICATE-----..."}]
```

The first certificate in each chain is treated as the leaf and checked against `host`. Wildcards match exactly one label, as browsers do: `*.example.com` covers `a.example.com` but not `a.b.example.com` or `example.com`.

## Checks

| Check | Severity | Why it matters |
| --- | --- | --- |
| expired | critical | clients already refuse it |
| expiring | high under 14 days, medium under 60 | time to renew before an outage |
| not-yet-valid | medium | wrong clock at issue time or deployed too early |
| weak-key | high | RSA under 2048 bits, EC under 256, any DSA |
| weak-signature | high (critical for MD5) | SHA-1/MD5 signatures are rejected by modern clients; self-signed roots are exempt |
| missing-san | medium | browsers ignore the Common Name |
| name-mismatch | high | the served leaf does not cover the host name |
| self-signed | medium | clients cannot verify a self-signed leaf |
| long-validity | low | over 398 days; fine for a private CA, not for public TLS |
| duplicate | low | the same certificate in several places, renew all copies together |
| wildcard | info | one key protects many hosts; keep it on few servers |

Unreadable or missing files are reported on stderr and the scan carries on.

## Design notes

- **Offline by design.** Scanning live hosts needs network access and permission; capturing chains is left to the operator so the tool can run anywhere.
- **Thresholds live in one `Policy`** so a team can set its own renewal window.
- **Wildcard and duplicate notes are deduplicated by SHA-256 fingerprint**, so one certificate copied to three places gives one note, not three.
- **Tests build real certificates on the fly** with `cryptography`. SHA-1 signing is refused by current OpenSSL, so `testcerts.with_sha1_signature_oid` relabels the signature algorithm in the DER to simulate an old certificate.

## Tests

```bash
pytest -q     # 21 tests
```

## License

MIT
