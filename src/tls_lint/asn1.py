"""A small, strict DER reader.

Every read is bounds-checked. Anything malformed raises ``ASN1Error`` (a
``ParseError``), never IndexError or UnicodeDecodeError.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from datetime import UTC, datetime


class ParseError(ValueError):
    """Base class for every input the parser rejects."""


class ASN1Error(ParseError):
    """Malformed DER or PEM."""


UNIVERSAL, APPLICATION, CONTEXT, PRIVATE = 0, 1, 2, 3

BOOLEAN, INTEGER, BIT_STRING, OCTET_STRING, NULL, OID = 1, 2, 3, 4, 5, 6
UTF8, SEQUENCE, SET, NUMERIC, PRINTABLE, T61, IA5 = 12, 16, 17, 18, 19, 20, 22
UTCTIME, GENTIME, VISIBLE, UNIVERSAL_STR, BMP = 23, 24, 26, 28, 30

MAX_LENGTH_OCTETS = 4


@dataclass(frozen=True, slots=True)
class TLV:
    cls: int
    constructed: bool
    tag: int
    raw: bytes
    hlen: int

    @property
    def value(self) -> bytes:
        return self.raw[self.hlen:]

    def is_(self, tag: int, cls: int = UNIVERSAL) -> bool:
        return self.cls == cls and self.tag == tag

    def children(self) -> list[TLV]:
        if not self.constructed:
            raise ASN1Error(f"expected constructed element, got primitive tag {self.tag}")
        return parse_all(self.value)


def read_tlv(buf: bytes, pos: int = 0) -> tuple[TLV, int]:
    n = len(buf)
    if pos >= n:
        raise ASN1Error("unexpected end of data reading tag")
    first = buf[pos]
    p = pos + 1
    cls, constructed, tag = first >> 6, bool(first & 0x20), first & 0x1F
    if tag == 0x1F:
        tag = 0
        for _ in range(4):
            if p >= n:
                raise ASN1Error("truncated high tag number")
            c = buf[p]
            p += 1
            tag = (tag << 7) | (c & 0x7F)
            if not c & 0x80:
                break
        else:
            raise ASN1Error("tag number too large")
    if p >= n:
        raise ASN1Error("missing length octet")
    length = buf[p]
    p += 1
    if length & 0x80:
        k = length & 0x7F
        if k == 0:
            raise ASN1Error("indefinite length is not allowed in DER")
        if k > MAX_LENGTH_OCTETS:
            raise ASN1Error(f"length field of {k} octets is too long")
        if p + k > n:
            raise ASN1Error("truncated length field")
        length = int.from_bytes(buf[p:p + k], "big")
        p += k
    if p + length > n:
        raise ASN1Error(f"length {length} overruns buffer ({n - p} bytes left)")
    return TLV(cls, constructed, tag, bytes(buf[pos:p + length]), p - pos), p + length


def parse_all(buf: bytes) -> list[TLV]:
    out, pos = [], 0
    while pos < len(buf):
        tlv, pos = read_tlv(buf, pos)
        out.append(tlv)
    return out


def parse_one(buf: bytes) -> TLV:
    tlv, end = read_tlv(buf, 0)
    if end != len(buf):
        raise ASN1Error(f"{len(buf) - end} trailing bytes after DER element")
    return tlv


def expect(t: TLV, tag: int, cls: int = UNIVERSAL, what: str = "element") -> TLV:
    if t.cls != cls or t.tag != tag:
        raise ASN1Error(f"{what}: expected tag {cls}:{tag}, got {t.cls}:{t.tag}")
    return t


def seq(t: TLV, what: str = "SEQUENCE") -> list[TLV]:
    return expect(t, SEQUENCE, what=what).children()


def decode_int(t: TLV) -> int:
    expect(t, INTEGER, what="INTEGER")
    if t.constructed or not t.value:
        raise ASN1Error("bad INTEGER encoding")
    return int.from_bytes(t.value, "big", signed=True)


def decode_bool(t: TLV) -> bool:
    expect(t, BOOLEAN, what="BOOLEAN")
    if len(t.value) != 1:
        raise ASN1Error("BOOLEAN must be one octet")
    return t.value != b"\x00"


def decode_octets(t: TLV) -> bytes:
    expect(t, OCTET_STRING, what="OCTET STRING")
    if t.constructed:
        raise ASN1Error("constructed OCTET STRING is not DER")
    return t.value


def decode_bitstring(t: TLV) -> tuple[bytes, int]:
    expect(t, BIT_STRING, what="BIT STRING")
    v = t.value
    if t.constructed or not v:
        raise ASN1Error("bad BIT STRING encoding")
    unused = v[0]
    if unused > 7 or (unused and len(v) == 1):
        raise ASN1Error("bad BIT STRING unused-bit count")
    return v[1:], unused


def decode_oid(t: TLV) -> str:
    expect(t, OID, what="OBJECT IDENTIFIER")
    v = t.value
    if t.constructed or not v or v[-1] & 0x80:
        raise ASN1Error("bad OBJECT IDENTIFIER encoding")
    arcs, cur, digits = [], 0, 0
    for b in v:
        cur = (cur << 7) | (b & 0x7F)
        digits += 1
        if digits > 20:
            raise ASN1Error("OID arc too large")
        if not b & 0x80:
            arcs.append(cur)
            cur, digits = 0, 0
    first = arcs[0]
    head = [0, first] if first < 40 else [1, first - 40] if first < 80 else [2, first - 80]
    return ".".join(str(a) for a in head + arcs[1:])


_STRING_CODECS = {
    UTF8: "utf-8", PRINTABLE: "ascii", IA5: "ascii", VISIBLE: "ascii", NUMERIC: "ascii",
    T61: "latin-1", BMP: "utf-16-be", UNIVERSAL_STR: "utf-32-be",
}


def is_string(t: TLV) -> bool:
    return t.cls == UNIVERSAL and t.tag in _STRING_CODECS


def decode_string(t: TLV) -> str:
    codec = _STRING_CODECS.get(t.tag) if t.cls == UNIVERSAL else None
    if codec is None or t.constructed:
        raise ASN1Error(f"not a string type: tag {t.cls}:{t.tag}")
    return _text(t.value, codec)


def decode_ia5(raw: bytes) -> str:
    return _text(raw, "ascii")


def _text(raw: bytes, codec: str) -> str:
    try:
        return raw.decode(codec)
    except UnicodeDecodeError as e:
        raise ASN1Error(f"invalid {codec} string") from e


_UTC = re.compile(r"(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z")
_GEN = re.compile(r"(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z")


def decode_time(t: TLV) -> datetime:
    if t.cls != UNIVERSAL or t.tag not in (UTCTIME, GENTIME) or t.constructed:
        raise ASN1Error(f"expected UTCTime or GeneralizedTime, got tag {t.cls}:{t.tag}")
    s = _text(t.value, "ascii")
    m = (_UTC if t.tag == UTCTIME else _GEN).fullmatch(s)
    if not m:
        raise ASN1Error(f"bad time string {s!r}")
    parts = [int(x) for x in m.groups()]
    if t.tag == UTCTIME:
        parts[0] += 1900 if parts[0] >= 50 else 2000
    try:
        return datetime(*parts, tzinfo=UTC)
    except ValueError as e:
        raise ASN1Error(f"impossible date {s!r}") from e


_PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)


def pem_blocks(data: bytes) -> list[tuple[str, bytes]]:
    out = []
    for m in _PEM.finditer(data):
        body = b"".join(m.group(2).split())
        try:
            out.append((m.group(1).decode(), base64.b64decode(body, validate=True)))
        except (binascii.Error, ValueError) as e:
            raise ASN1Error(f"bad base64 in PEM block {m.group(1).decode()!r}") from e
    return out


def load_cert_ders(data: bytes) -> list[bytes]:
    """Return the DER certificates in a PEM bundle, or the raw input if it is DER."""
    if b"-----BEGIN" in data:
        ders = [der for label, der in pem_blocks(data) if label in ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE")]
        if not ders:
            raise ASN1Error("no CERTIFICATE PEM blocks found")
        return ders
    if not data:
        raise ASN1Error("empty input")
    return [data]
