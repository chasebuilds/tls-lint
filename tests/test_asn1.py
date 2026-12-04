from datetime import UTC, datetime

import pytest

from tls_lint import asn1
from tls_lint.asn1 import ASN1Error, ParseError


def tlv(hexstr):
    return asn1.parse_one(bytes.fromhex(hexstr))


def test_short_and_long_length():
    t = asn1.parse_one(b"\x04\x81\x80" + b"a" * 128)
    assert len(t.value) == 128 and t.hlen == 3


@pytest.mark.parametrize("data,msg", [
    (b"", "end of data"), (b"\x30", "length"), (b"\x30\x80\x00\x00", "indefinite"),
    (b"\x30\x85\x00\x00\x00\x00\x01", "too long"), (b"\x04\x05abc", "overruns"), (b"\x05\x00\x00", "trailing"),
    (b"\x1f\xff\xff\xff\xff\x00", "tag number"),
])
def test_malformed(data, msg):
    with pytest.raises(ASN1Error, match=msg):
        asn1.parse_one(data)


def test_errors_are_typed():
    assert issubclass(ASN1Error, ParseError) and issubclass(ParseError, ValueError)


def test_integers():
    assert asn1.decode_int(tlv("020100")) == 0
    assert asn1.decode_int(tlv("0201ff")) == -1
    assert asn1.decode_int(tlv("02020080")) == 128
    with pytest.raises(ASN1Error):
        asn1.decode_int(tlv("0200"))


def test_oid():
    assert asn1.decode_oid(tlv("06092a864886f70d01010b")) == "1.2.840.113549.1.1.11"
    assert asn1.decode_oid(tlv("0603550403")) == "2.5.4.3"
    with pytest.raises(ASN1Error):
        asn1.decode_oid(tlv("060180"))


def test_bitstring():
    assert asn1.decode_bitstring(tlv("030205a0")) == (b"\xa0", 5)
    with pytest.raises(ASN1Error):
        asn1.decode_bitstring(tlv("03020800"))


def test_times():
    assert asn1.decode_time(tlv("170d3236303630313132303030305a")) == datetime(2026, 6, 1, 12, tzinfo=UTC)
    assert asn1.decode_time(tlv("170d3939313233313233353935395a")).year == 1999
    assert asn1.decode_time(tlv("180f32303530303130313030303030305a")).year == 2050
    with pytest.raises(ASN1Error):
        asn1.decode_time(tlv("170d3236313333313132303030305a"))  # month 13


def test_strings():
    assert asn1.decode_string(tlv("0c03c3a962")) == "éb"
    assert asn1.decode_string(tlv("1e0400410042")) == "AB"
    assert asn1.decode_string(tlv("130141")) == "A"
    with pytest.raises(ASN1Error):
        asn1.decode_string(tlv("1301ff"))
    with pytest.raises(ASN1Error):
        asn1.decode_string(tlv("0c02c328"))


def test_pem_roundtrip(factory):
    from gen import pem
    ders = [factory.leaf().der, factory.inter.der]
    data = b"junk before\n" + pem(ders) + b"\n-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"
    assert asn1.load_cert_ders(data) == ders
    assert asn1.load_cert_ders(ders[0]) == [ders[0]]
    with pytest.raises(ASN1Error):
        asn1.load_cert_ders(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
    with pytest.raises(ASN1Error):
        asn1.load_cert_ders(b"-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n")
