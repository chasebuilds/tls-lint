import json
import socket

import pytest

from gen import Factory, nginx_conf, pem
from tls_lint.cli import main


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("tls-lint must not open sockets")
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture(scope="module")
def files(tmp_path_factory):
    d = tmp_path_factory.mktemp("cli")
    f = Factory(seed=21)
    (d / "good.pem").write_bytes(pem([f.leaf().der]))
    (d / "bad.der").write_bytes(f.leaf(days=500, key="rsa1024").der)
    (d / "bundle.pem").write_bytes(pem([f.inter.der, f.leaf().der]))
    (d / "nginx.conf").write_text(nginx_conf(protocols="TLSv1 TLSv1.2", hsts=None))
    (d / "junk.pem").write_bytes(b"-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n")
    return d


def run(capsys, *argv):
    code = main([str(a) for a in argv])
    return code, capsys.readouterr().out


def test_cert_text(files, capsys):
    code, out = run(capsys, "cert", files / "bad.der", "--now", "2026-06-01T12:00:00")
    assert code == 1 and "TL001" in out and "TL006" in out


def test_clean_cert_exit_zero(files, capsys):
    code, out = run(capsys, "cert", files / "good.pem", "--now", "2026-06-01T12:00:00")
    assert code == 0 and "0 error(s)" in out


def test_json_and_sarif(files, capsys):
    code, out = run(capsys, "chain", files / "bundle.pem", "-f", "json", "--now", "2026-06-01T12:00:00")
    doc = json.loads(out)
    assert {f["lint_id"] for f in doc["findings"]} == {"TL040"} and len(doc["certificates"]) == 2
    assert code == 0  # TL040 is a warning
    code, out = run(capsys, "config", files / "nginx.conf", "-f", "sarif")
    sarif = json.loads(out)
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert {r["ruleId"] for r in results} >= {"TL060", "TL066"} and code == 1
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert all(rules[r["ruleIndex"]]["id"] == r["ruleId"] for r in results)
    assert any("region" in r["locations"][0]["physicalLocation"] for r in results)


def test_html_report(files, capsys, tmp_path):
    out_file = tmp_path / "r.html"
    run(capsys, "chain", files / "bundle.pem", "-f", "html", "-o", out_file)
    html = out_file.read_text(encoding="utf-8")
    assert "<svg" in html and "TL040" in html and "backdrop-filter" in html and "prefers-color-scheme" in html
    assert chr(0x2014) not in html


def test_parse_error_and_missing_file(files, capsys):
    code, out = run(capsys, "cert", files / "junk.pem", files / "nope.pem")
    assert code == 2 and "PARSE ERROR" in out


def test_fail_on_and_disable(files, capsys):
    assert run(capsys, "chain", files / "bundle.pem", "--fail-on", "warning", "--now", "2026-06-01T12:00:00")[0] == 1
    assert run(capsys, "cert", files / "bad.der", "--disable", "TL001,TL006", "--now", "2026-06-01T12:00:00")[0] == 0


def test_lints_listing(capsys):
    code, out = run(capsys, "lints")
    assert code == 0 and out.count("\n") >= 30
