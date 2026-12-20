import json
from datetime import datetime

import pytest

from certwatch import cli
from certwatch.checks import Policy, check_all, host_matches
from certwatch.inventory import load
from certwatch.testcerts import make_cert, pem, with_sha1_signature_oid, write

NOW = datetime(2026, 12, 20)
CA = make_cert("Test CA", now=NOW, days_valid=3650, ca=True)


def leaf(cn, **kw):
    """A leaf signed by the test CA (most real certificates are CA-issued)."""
    kw.setdefault("issuer", CA)
    return make_cert(cn, now=NOW, **kw)


def scan(tmp_path, name, data):
    certs, errors = load([write(tmp_path / name, data)])
    assert not errors
    return certs, check_all(certs, NOW)


def checks(findings):
    return {(f.check, f.severity) for f in findings}


@pytest.mark.parametrize("days_left,expected", [
    (-3, ("expired", "critical")),
    (5, ("expiring", "high")),
    (40, ("expiring", "medium")),
])
def test_expiry_thresholds(tmp_path, days_left, expected):
    cert, _ = leaf("a.test", starts_in_days=-30, days_valid=days_left + 30, sans=["a.test"])
    _, findings = scan(tmp_path, "a.pem", pem(cert))
    assert expected in checks(findings)


def test_healthy_cert_has_no_findings(tmp_path):
    cert, _ = leaf("ok.test", days_valid=200, sans=["ok.test"])
    _, findings = scan(tmp_path, "ok.pem", pem(cert))
    assert findings == []


def test_custom_policy_moves_threshold(tmp_path):
    cert, _ = leaf("a.test", days_valid=41, sans=["a.test"])
    certs, _ = load([write(tmp_path / "a.pem", pem(cert))])
    assert check_all(certs, NOW, Policy(warn_days=30)) == []


def test_not_yet_valid(tmp_path):
    cert, _ = leaf("future.test", starts_in_days=5, days_valid=200, sans=["future.test"])
    _, findings = scan(tmp_path, "f.pem", pem(cert))
    assert ("not-yet-valid", "medium") in checks(findings)


def test_weak_rsa_key(tmp_path):
    cert, _ = leaf("vpn.test", days_valid=200, sans=["vpn.test"], rsa_bits=1024)
    certs, findings = scan(tmp_path, "vpn.crt", pem(cert))
    assert certs[0].key_bits == 1024
    assert ("weak-key", "high") in checks(findings)


def test_sha1_signature_and_der_and_missing_san(tmp_path):
    cert, _ = leaf("printer", days_valid=1825)
    certs, findings = scan(tmp_path, "printer.der", with_sha1_signature_oid(cert))
    assert certs[0].sig_name == "sha1WithRSAEncryption"
    found = checks(findings)
    assert ("weak-signature", "high") in found
    assert ("missing-san", "medium") in found
    assert ("long-validity", "low") in found


def test_self_signed_leaf_and_ec_key(tmp_path):
    cert, _ = make_cert("grafana.test", now=NOW, days_valid=200, sans=["grafana.test"], rsa_bits=None)
    certs, findings = scan(tmp_path, "g.pem", pem(cert))
    assert certs[0].key_type.startswith("EC")
    assert checks(findings) == {("self-signed", "medium")}


def test_ca_signed_leaf_is_not_self_signed(tmp_path):
    ca = make_cert("Test CA", now=NOW, days_valid=3650, ca=True)
    leaf, _ = make_cert("app.test", now=NOW, days_valid=200, sans=["app.test"], issuer=ca)
    certs, findings = scan(tmp_path, "chain.pem", pem(leaf) + pem(ca[0]))
    assert [c.position for c in certs] == [0, 1]
    assert not certs[0].self_signed and certs[1].is_ca
    assert findings == []   # a long-lived CA is not a finding


@pytest.mark.parametrize("host,names,ok", [
    ("a.example.com", ["*.example.com"], True),
    ("a.b.example.com", ["*.example.com"], False),
    ("example.com", ["*.example.com"], False),
    ("WWW.Example.com.", ["www.example.com"], True),
    ("api.example.com", ["www.example.com"], False),
])
def test_host_matches(host, names, ok):
    assert host_matches(host, names) is ok


def test_host_export_name_mismatch_only_on_leaf(tmp_path):
    ca = make_cert("Test CA", now=NOW, days_valid=3650, ca=True)
    leaf, _ = make_cert("checkout.test", now=NOW, days_valid=200, sans=["checkout.test"], issuer=ca)
    chain = (pem(leaf) + pem(ca[0])).decode()
    export = [{"host": "checkout.test", "port": 443, "chain_pem": chain},
              {"host": "status.test", "port": 8443, "chain_pem": chain}]
    certs, findings = scan(tmp_path, "hosts.json", json.dumps(export).encode())
    assert len(certs) == 4
    mism = [f for f in findings if f.check == "name-mismatch"]
    assert [f.source for f in mism] == ["status.test:8443#0"]
    # the same leaf served from two hosts is reported as a duplicate
    assert any(f.check == "duplicate" for f in findings)


def test_wildcard_reported_once_per_certificate(tmp_path):
    cert, _ = leaf("*.apps.test", days_valid=200, sans=["*.apps.test"])
    write(tmp_path / "w1.pem", pem(cert))
    write(tmp_path / "copy" / "w2.pem", pem(cert))
    certs, errors = load([tmp_path])
    findings = check_all(certs, NOW)
    assert len(certs) == 2 and not errors
    assert [f.check for f in findings].count("wildcard") == 1
    dup = [f for f in findings if f.check == "duplicate"]
    assert len(dup) == 1 and "2 places" in dup[0].detail


def test_bad_and_missing_files_are_reported_not_fatal(tmp_path):
    good, _ = leaf("ok.test", days_valid=200, sans=["ok.test"])
    write(tmp_path / "ok.pem", pem(good))
    write(tmp_path / "broken.crt", b"not a certificate")
    certs, errors = load([tmp_path, tmp_path / "nope.pem"])
    assert len(certs) == 1
    assert any("broken.crt" in e for e in errors)
    assert any("not found" in e for e in errors)


def test_findings_sorted_by_severity(tmp_path):
    expired, _ = leaf("old.test", starts_in_days=-100, days_valid=50, sans=["old.test"])
    weak, _ = leaf("weak.test", days_valid=200, sans=["weak.test"], rsa_bits=1024)
    write(tmp_path / "a.pem", pem(weak))
    write(tmp_path / "b.pem", pem(expired))
    certs, _ = load([tmp_path])
    sev = [f.severity for f in check_all(certs, NOW)]
    assert sev == ["critical", "high"]


def test_cli_exit_codes_and_formats(tmp_path, capsys):
    cert, _ = leaf("soon.test", days_valid=11, sans=["soon.test"])
    p = write(tmp_path / "soon.pem", pem(cert))
    assert cli.main(["scan", str(p), "--now", "2026-12-20", "--fail-on", "high"]) == 1
    assert cli.main(["scan", str(p), "--now", "2026-12-20", "--fail-on", "critical"]) == 0
    capsys.readouterr()
    cli.main(["scan", str(p), "--now", "2026-12-20", "--format", "alerts", "--min-severity", "high"])
    out = capsys.readouterr().out
    assert out.startswith("[HIGH] soon.test: expires in 10 days")
    out_file = tmp_path / "r.json"
    cli.main(["scan", str(p), "--now", "2026-12-20", "--format", "json", "-o", str(out_file)])
    data = json.loads(out_file.read_text())
    assert data and "findings" in data
    assert cli.main(["scan", str(tmp_path / "missing.pem")]) == 2


def test_cli_csv_inventory(tmp_path, capsys):
    cert, _ = leaf("inv.test", days_valid=200, sans=["inv.test"])
    p = write(tmp_path / "inv.pem", pem(cert))
    cli.main(["scan", str(p), "--now", "2026-12-20", "--format", "csv"])
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 2 and "inv.test" in lines[1]
