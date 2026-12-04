import pytest

from crosscheck import FIELDS, compare
from gen import cert_cases
from tls_lint import oids as O
from tls_lint.x509 import CertificateError, parse_certificate


def test_agreement_with_cryptography_on_every_case(factory):
    mismatches = {}
    for name, build, _ in cert_cases(factory):
        res = compare(build())
        bad = [k for k, ok in res.items() if not ok]
        if bad:
            mismatches[name] = bad
    assert not mismatches
    assert len(FIELDS) >= 25


def test_decoded_fields(factory):
    c = parse_certificate(factory.leaf(key="ec256", sans=["www.example.com", "ip:192.0.2.1", "email:admin@example.com",
                                                          "uri:https://example.com/"]).der)
    assert c.version == 3 and c.serial > 0
    assert c.public_key.algorithm == "ec" and c.public_key.curve == "P-256"
    assert c.san.dns == ["www.example.com"] and c.san.ip == ["192.0.2.1"]
    assert c.san.email == ["admin@example.com"] and c.san.uri == ["https://example.com/"]
    assert c.basic_constraints == (False, None)
    assert c.key_usage == {"digitalSignature"}
    assert c.eku == [O.EKU_SERVER_AUTH, O.EKU_CLIENT_AUTH]
    assert c.ski and c.aki_keyid == parse_certificate(factory.inter.der).ski
    assert c.crl_dps == ["http://crl.example.com/issuing.crl"]
    assert (O.AIA_CA_ISSUERS, "http://ca.example.com/issuing.crt") in c.aia
    assert c.policies == ["2.23.140.1.2.1"] and c.sct_count == 2
    assert c.common_names == ["www.example.com"] and "CN=www.example.com" in str(c.subject)


def test_rsa_and_ed25519_keys(factory):
    r = parse_certificate(factory.leaf().der).public_key
    assert (r.algorithm, r.bits, r.rsa_e) == ("rsa", 2048, 65537)
    assert parse_certificate(factory.leaf(key="ed25519").der).public_key.algorithm == "ed25519"


def test_name_constraints(factory):
    c = parse_certificate(factory.make_ca("NC CA", factory.root, "ca_inter", 0, nc=True).der)
    assert c.name_constraints == {"permitted": [("DNS", "example.com")], "excluded": [("IP", "10.0.0.0/8")]}
    assert c.is_ca and c.path_len == 0


def test_v1_and_negative_serial(factory):
    assert parse_certificate(factory.v1()).version == 1
    assert parse_certificate(factory.with_serial(-5)).serial == -5


def test_duplicate_extension_rejected(factory):
    der = factory.leaf().der
    from gen import contents, split_der
    from gen import der as enc
    top = split_der(contents(der))
    fields = split_der(contents(top[0]))
    inner = split_der(contents(split_der(contents(fields[-1]))[0]))
    dup = enc(0xA3, enc(0x30, b"".join(inner + inner[:1])))
    tbs = enc(0x30, b"".join(fields[:-1] + [dup]))
    with pytest.raises(CertificateError, match="duplicate"):
        parse_certificate(enc(0x30, tbs + top[1] + top[2]))
