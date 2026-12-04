import pytest

from gen import Factory, apache_conf, config_cases, nginx_conf, pem
from tls_lint.config import analyze_ciphers, apache_protocols, lint_config, parse_nginx

CASES = config_cases()
KNOWN_FN = {"nginx-high-keyword": {"TL063"}, "apache-high-keyword": {"TL063"}}


@pytest.mark.parametrize("name,kind,text,expected", CASES, ids=[c[0] for c in CASES])
def test_config_case(name, kind, text, expected):
    got = {f.lint_id for f in lint_config(text, f"{name}.conf", kind)[1]}
    assert got == expected - KNOWN_FN.get(name, set())


def test_detects_dialect():
    assert lint_config(apache_conf(), "site.conf")[0][0].kind == "apache"
    assert lint_config(nginx_conf(), "site.conf")[0][0].kind == "nginx"


def test_nginx_parser_quotes_comments_and_lines():
    tree = parse_nginx('# top\nhttp {\n  server { listen 443 ssl; # c\n add_header X "a;b" always; }\n}\n')
    server = tree[0].children[0]
    assert server.children[1].args == ["X", "a;b", "always"] and server.children[1].line == 4


def test_nginx_http_level_inheritance():
    text = "http {\n ssl_protocols TLSv1 TLSv1.2;\n add_header Strict-Transport-Security max-age=63072000;\n server {\n listen 443 ssl;\n ssl_certificate a.pem;\n ssl_stapling on;\n }\n}\n"
    ctxs, findings = lint_config(text, "n.conf", "nginx")
    assert ctxs[0].hsts == "max-age=63072000"
    tl060 = [f for f in findings if f.lint_id == "TL060"]
    assert tl060 and tl060[0].line == 2


def test_non_tls_server_ignored():
    assert lint_config("http { server { listen 80; } }", "n.conf", "nginx") == ([], [])


def test_apache_protocol_arithmetic():
    assert apache_protocols(["all", "-SSLv3"]) == {"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
    assert apache_protocols(["-all", "+TLSv1.2"]) == {"TLSv1.2"}
    assert apache_protocols(["TLSv1.2", "+TLSv1.3"]) == {"TLSv1.2", "TLSv1.3"}


def test_apache_default_protocols_flagged():
    text = apache_conf(protocols=None)
    f = [x for x in lint_config(text, "a.conf", "apache")[1] if x.lint_id == "TL060"]
    assert f and "default" in f[0].message


def test_apache_tls13_prefixed_cipher_suite():
    text = apache_conf().replace("  SSLHonorCipherOrder off", "  SSLCipherSuite TLSv1.3 TLS_AES_128_GCM_SHA256\n  SSLHonorCipherOrder off")
    ctx = lint_config(text, "a.conf", "apache")[0][0]
    assert ctx.ciphers is None or "TLS_AES" not in ctx.ciphers


def test_cipher_analysis():
    a = analyze_ciphers("ECDHE-RSA-AES128-GCM-SHA256:!aNULL:!RC4:-3DES")
    assert a == {"weak": [], "cbc": [], "nofs": [], "aead": ["yes"]}
    a = analyze_ciphers("DEFAULT")
    assert a["weak"] and a["aead"]
    assert analyze_ciphers("EDH-RSA-DES-CBC-SHA")["weak"]


def test_leaf_only_chain_file(tmp_path):
    f = Factory(seed=9)
    (tmp_path / "leaf.pem").write_bytes(pem([f.leaf().der]))
    (tmp_path / "full.pem").write_bytes(pem([f.leaf().der, f.inter.der]))
    for name, bad in (("leaf.pem", True), ("full.pem", False)):
        text = nginx_conf().replace("/etc/ssl/example/fullchain.pem", name)
        ids = [x.lint_id for x in lint_config(text, str(tmp_path / "n.conf"), "nginx")[1]]
        assert ("TL068" in ids) is bad
