from datetime import timedelta

import pytest

from gen import NOW, Factory, cert_cases, chain_cases, config_cases
from tls_lint.certlints import LintContext, lint_certificate
from tls_lint.chain import analyze_chain
from tls_lint.rules import REGISTRY
from tls_lint.x509 import parse_certificate

_F = Factory(seed=3)
CERT = cert_cases(_F)
CHAIN = chain_cases(_F)


@pytest.mark.parametrize("name,build,expected", CERT, ids=[c[0] for c in CERT])
def test_cert_case(name, build, expected, ctx):
    got = {f.lint_id for f in lint_certificate(parse_certificate(build()), ctx)}
    assert got == expected


@pytest.mark.parametrize("name,build,expected", CHAIN, ids=[c[0] for c in CHAIN])
def test_chain_case(name, build, expected, ctx):
    certs = [parse_certificate(d) for d in build()]
    got = {f.lint_id for f in analyze_chain(certs, ctx, cert_lints=False).findings}
    assert got == expected


def test_every_lint_has_metadata_and_a_positive_case():
    covered = set().union(*(e for *_, e in CERT), *(e for *_, e in CHAIN), *(e for *_, e in config_cases()))
    for lint in REGISTRY.values():
        assert lint.id.startswith("TL") and lint.citation and len(lint.explanation) > 20
        assert lint.severity in ("info", "warning", "error")
        assert chr(0x2014) not in lint.explanation + lint.citation
        assert lint.id in covered, f"{lint.id} has no eval case"
    assert len(REGISTRY) >= 30


def test_expiry_window_is_configurable():
    c = parse_certificate(_F.leaf(start=-80, days=90).der)
    assert "TL032" not in {f.lint_id for f in lint_certificate(c, LintContext(now=NOW, expiry_days=5))}
    assert "TL032" in {f.lint_id for f in lint_certificate(c, LintContext(now=NOW, expiry_days=15))}
    assert "TL030" in {f.lint_id for f in lint_certificate(c, LintContext(now=NOW + timedelta(days=30)))}


def test_trust_anchor_resolves_top(ctx):
    leaf, inter = parse_certificate(_F.leaf().der), parse_certificate(_F.inter.der)
    root = parse_certificate(_F.root.der)
    res = analyze_chain([leaf, inter], ctx, trust=[root], cert_lints=False)
    assert res.issuers == [1, 2] and res.signatures == [True, True]
    assert not res.findings


def test_chain_runs_cert_lints_too(ctx):
    certs = [parse_certificate(_F.leaf(days=500).der), parse_certificate(_F.inter.der)]
    assert "TL001" in {f.lint_id for f in analyze_chain(certs, ctx).findings}
