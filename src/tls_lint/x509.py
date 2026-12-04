"""X.509 v3 certificate decoding on top of the DER reader (RFC 5280 section 4)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime

from . import asn1
from . import oids as O
from .asn1 import CONTEXT, TLV, ASN1Error, ParseError


class CertificateError(ParseError):
    """Well-formed DER that is not a valid certificate structure."""


@dataclass(slots=True)
class Name:
    rdns: list[list[tuple[str, str]]]
    raw: bytes

    def get(self, oid: str) -> list[str]:
        return [v for rdn in self.rdns for o, v in rdn if o == oid]

    @property
    def key(self) -> tuple:
        """Comparison key: attribute values case-folded with whitespace collapsed (RFC 5280 7.1, simplified)."""
        return tuple(tuple(sorted((o, " ".join(v.split()).casefold()) for o, v in rdn)) for rdn in self.rdns)

    def __str__(self) -> str:
        parts = []
        for rdn in reversed(self.rdns):
            parts.append("+".join(f"{O.NAME_ATTRS.get(o, o)}={v}" for o, v in rdn))
        return ",".join(parts) or "(empty)"


@dataclass(slots=True)
class PublicKey:
    algorithm: str
    oid: str
    bits: int
    raw: bytes
    curve: str | None = None
    curve_oid: str | None = None
    rsa_n: int | None = None
    rsa_e: int | None = None


@dataclass(slots=True)
class Extension:
    oid: str
    critical: bool
    value: bytes


@dataclass(slots=True)
class GeneralNames:
    dns: list[str] = field(default_factory=list)
    ip: list[str] = field(default_factory=list)
    email: list[str] = field(default_factory=list)
    uri: list[str] = field(default_factory=list)
    dirname: list[str] = field(default_factory=list)
    other: int = 0

    def all(self) -> list[tuple[str, str]]:
        return ([("DNS", v) for v in self.dns] + [("IP", v) for v in self.ip] + [("email", v) for v in self.email]
                + [("URI", v) for v in self.uri] + [("DirName", v) for v in self.dirname])


@dataclass(slots=True)
class Certificate:
    der: bytes
    tbs_raw: bytes
    version: int
    serial: int
    serial_len: int
    tbs_sig_oid: str
    sig_oid: str
    issuer: Name
    subject: Name
    not_before: datetime
    not_after: datetime
    public_key: PublicKey
    signature: bytes
    extensions: dict[str, Extension]
    basic_constraints: tuple[bool, int | None] | None = None
    key_usage: set[str] | None = None
    eku: list[str] | None = None
    san: GeneralNames | None = None
    ski: bytes | None = None
    aki_keyid: bytes | None = None
    crl_dps: list[str] = field(default_factory=list)
    aia: list[tuple[str, str]] = field(default_factory=list)
    policies: list[str] = field(default_factory=list)
    name_constraints: dict[str, list[tuple[str, str]]] | None = None
    sct_count: int | None = None

    @property
    def is_ca(self) -> bool:
        return bool(self.basic_constraints and self.basic_constraints[0])

    @property
    def path_len(self) -> int | None:
        return self.basic_constraints[1] if self.basic_constraints else None

    @property
    def self_issued(self) -> bool:
        return self.subject.key == self.issuer.key and (self.aki_keyid is None or self.ski is None or self.aki_keyid == self.ski)

    @property
    def common_names(self) -> list[str]:
        return self.subject.get(O.CN)

    @property
    def label(self) -> str:
        cn = self.common_names
        return cn[0] if cn else str(self.subject)

    @property
    def sig_name(self) -> str:
        return O.SIG_NAMES.get(self.sig_oid, self.sig_oid)


def parse_name(t: TLV) -> Name:
    rdns = []
    for rdn in asn1.seq(t, "Name"):
        asn1.expect(rdn, asn1.SET, what="RDN")
        atvs = []
        for atv in rdn.children():
            parts = asn1.seq(atv, "AttributeTypeAndValue")
            if len(parts) != 2:
                raise CertificateError("AttributeTypeAndValue must have two parts")
            val = asn1.decode_string(parts[1]) if asn1.is_string(parts[1]) else parts[1].value.hex()
            atvs.append((asn1.decode_oid(parts[0]), val))
        if not atvs:
            raise CertificateError("empty RDN")
        rdns.append(atvs)
    return Name(rdns, t.raw)


def _alg(t: TLV) -> tuple[str, TLV | None]:
    parts = asn1.seq(t, "AlgorithmIdentifier")
    if not parts:
        raise CertificateError("empty AlgorithmIdentifier")
    return asn1.decode_oid(parts[0]), parts[1] if len(parts) > 1 else None


def parse_spki(t: TLV) -> PublicKey:
    parts = asn1.seq(t, "SubjectPublicKeyInfo")
    if len(parts) != 2:
        raise CertificateError("SubjectPublicKeyInfo must have two parts")
    oid, params = _alg(parts[0])
    key, unused = asn1.decode_bitstring(parts[1])
    if unused:
        raise CertificateError("public key BIT STRING has unused bits")
    if oid in (O.RSA, O.RSA_PSS):
        nums = asn1.seq(asn1.parse_one(key), "RSAPublicKey")
        if len(nums) != 2:
            raise CertificateError("RSAPublicKey must have two integers")
        n, e = asn1.decode_int(nums[0]), asn1.decode_int(nums[1])
        if n <= 0 or e <= 0:
            raise CertificateError("RSA modulus and exponent must be positive")
        return PublicKey("rsa", oid, n.bit_length(), t.raw, rsa_n=n, rsa_e=e)
    if oid == O.EC:
        if params is None or not params.is_(asn1.OID):
            raise CertificateError("EC key without a named curve")
        curve_oid = asn1.decode_oid(params)
        name, bits = O.CURVES.get(curve_oid, (curve_oid, (max(len(key) - 1, 0) // 2) * 8))
        return PublicKey("ec", oid, bits, t.raw, curve=name, curve_oid=curve_oid)
    if oid == O.ED25519:
        return PublicKey("ed25519", oid, 256, t.raw)
    if oid == O.ED448:
        return PublicKey("ed448", oid, 456, t.raw)
    if oid == O.DSA:
        return PublicKey("dsa", oid, 0, t.raw)
    return PublicKey("unknown", oid, 0, t.raw)


def _ip(raw: bytes) -> str:
    if len(raw) in (4, 16):
        return str(ipaddress.ip_address(raw))
    if len(raw) in (8, 32):
        half = len(raw) // 2
        net = ipaddress.ip_address(raw[:half])
        mask = int.from_bytes(raw[half:], "big")
        prefix = bin(mask).count("1")
        return f"{net}/{prefix}"
    raise CertificateError(f"iPAddress of {len(raw)} bytes")


def parse_general_name(t: TLV, gn: GeneralNames) -> None:
    if t.cls != CONTEXT:
        raise CertificateError("GeneralName must be context-tagged")
    if t.tag == 1:
        gn.email.append(asn1.decode_ia5(t.value))
    elif t.tag == 2:
        gn.dns.append(asn1.decode_ia5(t.value))
    elif t.tag == 6:
        gn.uri.append(asn1.decode_ia5(t.value))
    elif t.tag == 7:
        gn.ip.append(_ip(t.value))
    elif t.tag == 4:
        inner = t.children()
        if len(inner) != 1:
            raise CertificateError("directoryName must wrap one Name")
        gn.dirname.append(str(parse_name(inner[0])))
    elif t.tag in (0, 3, 5, 8):
        gn.other += 1
    else:
        raise CertificateError(f"unknown GeneralName tag {t.tag}")


def parse_general_names(items: list[TLV]) -> GeneralNames:
    gn = GeneralNames()
    for item in items:
        parse_general_name(item, gn)
    return gn


def _ext_bc(c: Certificate, v: TLV) -> None:
    parts = asn1.seq(v, "BasicConstraints")
    ca, plen, i = False, None, 0
    if i < len(parts) and parts[i].is_(asn1.BOOLEAN):
        ca, i = asn1.decode_bool(parts[i]), i + 1
    if i < len(parts):
        plen, i = asn1.decode_int(parts[i]), i + 1
    if i != len(parts):
        raise CertificateError("extra fields in BasicConstraints")
    c.basic_constraints = (ca, plen)


def _ext_ku(c: Certificate, v: TLV) -> None:
    bits, _ = asn1.decode_bitstring(v)
    c.key_usage = {name for i, name in enumerate(O.KU_BITS) if i // 8 < len(bits) and bits[i // 8] & (0x80 >> (i % 8))}


def _ext_eku(c: Certificate, v: TLV) -> None:
    c.eku = [asn1.decode_oid(x) for x in asn1.seq(v, "ExtKeyUsage")]


def _ext_san(c: Certificate, v: TLV) -> None:
    c.san = parse_general_names(asn1.seq(v, "SubjectAltName"))


def _ext_ski(c: Certificate, v: TLV) -> None:
    c.ski = asn1.decode_octets(v)


def _ext_aki(c: Certificate, v: TLV) -> None:
    for part in asn1.seq(v, "AuthorityKeyIdentifier"):
        if part.cls == CONTEXT and part.tag == 0:
            c.aki_keyid = part.value


def _ext_crldp(c: Certificate, v: TLV) -> None:
    for dp in asn1.seq(v, "CRLDistributionPoints"):
        for part in asn1.seq(dp, "DistributionPoint"):
            if part.cls == CONTEXT and part.tag == 0:
                for name in part.children():
                    if name.cls == CONTEXT and name.tag == 0:
                        c.crl_dps.extend(u for _, u in parse_general_names(name.children()).all())


def _ext_aia(c: Certificate, v: TLV) -> None:
    for ad in asn1.seq(v, "AuthorityInfoAccess"):
        parts = asn1.seq(ad, "AccessDescription")
        if len(parts) != 2:
            raise CertificateError("AccessDescription must have two parts")
        gn = GeneralNames()
        parse_general_name(parts[1], gn)
        loc = gn.all()
        c.aia.append((asn1.decode_oid(parts[0]), loc[0][1] if loc else ""))


def _ext_policies(c: Certificate, v: TLV) -> None:
    for pi in asn1.seq(v, "CertificatePolicies"):
        parts = asn1.seq(pi, "PolicyInformation")
        if not parts:
            raise CertificateError("empty PolicyInformation")
        c.policies.append(asn1.decode_oid(parts[0]))


def _ext_nc(c: Certificate, v: TLV) -> None:
    out: dict[str, list[tuple[str, str]]] = {"permitted": [], "excluded": []}
    for part in asn1.seq(v, "NameConstraints"):
        if part.cls != CONTEXT or part.tag not in (0, 1):
            raise CertificateError("bad NameConstraints field")
        key = "permitted" if part.tag == 0 else "excluded"
        for sub in part.children():
            fields = asn1.seq(sub, "GeneralSubtree")
            if not fields:
                raise CertificateError("empty GeneralSubtree")
            out[key].extend(parse_general_names([fields[0]]).all())
    c.name_constraints = out


def _ext_sct(c: Certificate, v: TLV) -> None:
    data = asn1.decode_octets(v)
    if len(data) < 2:
        raise CertificateError("SCT list too short")
    total = int.from_bytes(data[:2], "big")
    if total != len(data) - 2:
        raise CertificateError("SCT list length mismatch")
    pos, count = 2, 0
    while pos < len(data):
        if pos + 2 > len(data):
            raise CertificateError("truncated SCT length")
        n = int.from_bytes(data[pos:pos + 2], "big")
        pos += 2 + n
        if n == 0 or pos > len(data):
            raise CertificateError("SCT overruns list")
        count += 1
    c.sct_count = count


_EXT_PARSERS = {
    O.EXT_BC: _ext_bc, O.EXT_KU: _ext_ku, O.EXT_EKU: _ext_eku, O.EXT_SAN: _ext_san, O.EXT_SKI: _ext_ski,
    O.EXT_AKI: _ext_aki, O.EXT_CRLDP: _ext_crldp, O.EXT_AIA: _ext_aia, O.EXT_POLICIES: _ext_policies,
    O.EXT_NC: _ext_nc, O.EXT_SCT: _ext_sct,
}


def parse_certificate(der: bytes) -> Certificate:
    try:
        return _parse(der)
    except (ValueError, OverflowError) as e:
        if isinstance(e, ParseError):
            raise
        raise CertificateError(str(e)) from e


def _parse(der: bytes) -> Certificate:
    top = asn1.seq(asn1.parse_one(der), "Certificate")
    if len(top) != 3:
        raise CertificateError("Certificate must have three parts")
    tbs = asn1.seq(top[0], "TBSCertificate")
    sig_oid, _ = _alg(top[1])
    signature, unused = asn1.decode_bitstring(top[2])
    if unused:
        raise CertificateError("signature BIT STRING has unused bits")

    i, version = 0, 1
    if tbs and tbs[0].cls == CONTEXT and tbs[0].tag == 0:
        inner = tbs[0].children()
        if len(inner) != 1:
            raise CertificateError("bad version wrapper")
        version, i = asn1.decode_int(inner[0]) + 1, 1
    if len(tbs) < i + 6:
        raise CertificateError("TBSCertificate is missing fields")
    serial_tlv = asn1.expect(tbs[i], asn1.INTEGER, what="serialNumber")
    serial = asn1.decode_int(serial_tlv)
    tbs_sig_oid, _ = _alg(tbs[i + 1])
    issuer = parse_name(tbs[i + 2])
    validity = asn1.seq(tbs[i + 3], "Validity")
    if len(validity) != 2:
        raise CertificateError("Validity must have two times")
    subject = parse_name(tbs[i + 4])
    pk = parse_spki(tbs[i + 5])

    cert = Certificate(
        der=der, tbs_raw=top[0].raw, version=version, serial=serial, serial_len=len(serial_tlv.value),
        tbs_sig_oid=tbs_sig_oid, sig_oid=sig_oid, issuer=issuer, subject=subject,
        not_before=asn1.decode_time(validity[0]), not_after=asn1.decode_time(validity[1]),
        public_key=pk, signature=signature, extensions={},
    )
    for t in tbs[i + 6:]:
        if t.cls != CONTEXT or t.tag not in (1, 2, 3):
            raise CertificateError(f"unexpected TBSCertificate field {t.cls}:{t.tag}")
        if t.tag == 3:
            wrapped = t.children()
            if len(wrapped) != 1:
                raise CertificateError("bad extensions wrapper")
            _parse_extensions(cert, asn1.seq(wrapped[0], "Extensions"))
    return cert


def _parse_extensions(cert: Certificate, items: list[TLV]) -> None:
    for item in items:
        parts = asn1.seq(item, "Extension")
        if len(parts) not in (2, 3):
            raise CertificateError("Extension must have two or three parts")
        oid = asn1.decode_oid(parts[0])
        critical = asn1.decode_bool(parts[1]) if len(parts) == 3 else False
        value = asn1.decode_octets(parts[-1])
        if oid in cert.extensions:
            raise CertificateError(f"duplicate extension {oid}")
        cert.extensions[oid] = Extension(oid, critical, value)
        parser = _EXT_PARSERS.get(oid)
        if parser:
            try:
                parser(cert, asn1.parse_one(value))
            except ASN1Error as e:
                raise CertificateError(f"extension {oid}: {e}") from e


def load_certificates(data: bytes) -> list[Certificate]:
    return [parse_certificate(d) for d in asn1.load_cert_ders(data)]
