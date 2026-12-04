"""Compare tls-lint's from-scratch parse with cryptography's parse, and fuzz the parser."""

from __future__ import annotations

import ipaddress
import random
import warnings

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtensionOID

from tls_lint.asn1 import ParseError
from tls_lint.certlints import LintContext, lint_certificate
from tls_lint.x509 import parse_certificate

FIELDS = ["version", "serial", "sig_oid", "issuer", "subject", "not_before", "not_after", "key_type", "key_size",
          "curve", "rsa_e", "san_dns", "san_ip", "san_email", "san_uri", "basic_constraints", "key_usage", "eku", "ski",
          "aki", "crl_dp", "aia", "policies", "name_constraints", "sct_count", "extension_oids"]

_KU = ["digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
       "key_cert_sign", "crl_sign"]
_KU_OURS = ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement", "keyCertSign", "cRLSign"]


def _ext(c, cls):
    try:
        return c.extensions.get_extension_for_class(cls).value
    except x509.ExtensionNotFound:
        return None


def _gn(names, kind):
    return [str(n.value) for n in names if isinstance(n, kind)] if names is not None else None


def theirs(der: bytes) -> dict:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return _theirs(x509.load_der_x509_certificate(der))


def _theirs(c) -> dict:
    pk = c.public_key()
    san = _ext(c, x509.SubjectAlternativeName)
    bc = _ext(c, x509.BasicConstraints)
    ku = _ext(c, x509.KeyUsage)
    eku = _ext(c, x509.ExtendedKeyUsage)
    ski = _ext(c, x509.SubjectKeyIdentifier)
    aki = _ext(c, x509.AuthorityKeyIdentifier)
    crl = _ext(c, x509.CRLDistributionPoints)
    aia = _ext(c, x509.AuthorityInformationAccess)
    pol = _ext(c, x509.CertificatePolicies)
    nc = _ext(c, x509.NameConstraints)
    try:
        sct = len(c.extensions.get_extension_for_oid(ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS).value)
    except x509.ExtensionNotFound:
        sct = None
    if isinstance(pk, rsa.RSAPublicKey):
        ktype, ksize, curve, e = "rsa", pk.key_size, None, pk.public_numbers().e
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        ktype, ksize, curve, e = "ec", pk.curve.key_size, pk.curve.name, None
    elif isinstance(pk, ed25519.Ed25519PublicKey):
        ktype, ksize, curve, e = "ed25519", 256, None, None
    else:
        ktype, ksize, curve, e = "other", None, None, None

    def nc_list(subtrees):
        out = []
        for g in subtrees or []:
            v = g.value
            out.append(str(v) if not isinstance(v, (ipaddress.IPv4Network, ipaddress.IPv6Network)) else v.with_prefixlen)
        return out

    return {
        "version": c.version.value + 1, "serial": c.serial_number, "sig_oid": c.signature_algorithm_oid.dotted_string,
        "issuer": [(a.oid.dotted_string, a.value) for a in c.issuer], "subject": [(a.oid.dotted_string, a.value) for a in c.subject],
        "not_before": c.not_valid_before_utc, "not_after": c.not_valid_after_utc, "key_type": ktype, "key_size": ksize,
        "curve": curve, "rsa_e": e,
        "san_dns": _gn(san, x509.DNSName), "san_ip": _gn(san, x509.IPAddress), "san_email": _gn(san, x509.RFC822Name),
        "san_uri": _gn(san, x509.UniformResourceIdentifier),
        "basic_constraints": None if bc is None else (bc.ca, bc.path_length),
        "key_usage": None if ku is None else sorted(o for o, t in zip(_KU_OURS, _KU, strict=True) if getattr(ku, t)),
        "eku": None if eku is None else [o.dotted_string for o in eku],
        "ski": None if ski is None else ski.digest, "aki": None if aki is None else aki.key_identifier,
        "crl_dp": [] if crl is None else [n.value for dp in crl for n in dp.full_name or []],
        "aia": [] if aia is None else [(d.access_method.dotted_string, d.access_location.value) for d in aia],
        "policies": [] if pol is None else [p.policy_identifier.dotted_string for p in pol],
        "name_constraints": None if nc is None else (nc_list(nc.permitted_subtrees), nc_list(nc.excluded_subtrees)),
        "sct_count": sct, "extension_oids": sorted(x.oid.dotted_string for x in c.extensions),
    }


_CURVE_MAP = {"P-256": "secp256r1", "P-384": "secp384r1", "P-521": "secp521r1", "secp256k1": "secp256k1"}


def ours(der: bytes) -> dict:
    c = parse_certificate(der)
    pk = c.public_key
    san = c.san
    return {
        "version": c.version, "serial": c.serial, "sig_oid": c.sig_oid,
        "issuer": [a for rdn in c.issuer.rdns for a in rdn], "subject": [a for rdn in c.subject.rdns for a in rdn],
        "not_before": c.not_before, "not_after": c.not_after, "key_type": pk.algorithm if pk.algorithm in ("rsa", "ec", "ed25519") else "other",
        "key_size": pk.bits if pk.algorithm in ("rsa", "ec", "ed25519") else None,
        "curve": _CURVE_MAP.get(pk.curve, pk.curve) if pk.curve else None, "rsa_e": pk.rsa_e,
        "san_dns": san.dns if san else None, "san_ip": san.ip if san else None, "san_email": san.email if san else None,
        "san_uri": san.uri if san else None, "basic_constraints": c.basic_constraints,
        "key_usage": None if c.key_usage is None else sorted(c.key_usage - {"encipherOnly", "decipherOnly"}),
        "eku": c.eku, "ski": c.ski, "aki": c.aki_keyid, "crl_dp": c.crl_dps, "aia": c.aia, "policies": c.policies,
        "name_constraints": None if c.name_constraints is None else tuple([v for _, v in c.name_constraints[k]] for k in ("permitted", "excluded")),
        "sct_count": c.sct_count, "extension_oids": sorted(c.extensions),
    }


def compare(der: bytes) -> dict[str, bool]:
    a, b = ours(der), theirs(der)
    return {k: a[k] == b[k] for k in FIELDS}


def mutate(der: bytes, rng: random.Random) -> bytes:
    b = bytearray(der)
    op = rng.randrange(6)
    if op == 0:
        for _ in range(rng.randint(1, 4)):
            b[rng.randrange(len(b))] = rng.randrange(256)
    elif op == 1:
        b = b[:rng.randrange(1, len(b))]
    elif op == 2:
        i = rng.randrange(len(b))
        b[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
    elif op == 3:
        i = rng.randrange(len(b))
        del b[i:i + rng.randint(1, 16)]
    elif op == 4:
        i = rng.randrange(min(len(b), 64))
        b[i] = rng.choice([0x80, 0x84, 0x85, 0xFF, 0x00, 0x7F, 0x1F, 0x3F])
    else:
        i = rng.randrange(len(b))
        b[i] ^= 1 << rng.randrange(8)
    return bytes(b)


def fuzz(seeds: list[bytes], n: int, seed: int = 1234) -> dict[str, int]:
    """Mutate seed certs n times. Anything other than success or ParseError propagates and fails the run."""
    rng = random.Random(seed)
    stats = {"mutations": n, "parsed": 0, "typed_error": 0}
    ctx = LintContext()
    for _ in range(n):
        data = mutate(rng.choice(seeds), rng)
        try:
            cert = parse_certificate(data)
        except ParseError:
            stats["typed_error"] += 1
            continue
        lint_certificate(cert, ctx)
        stats["parsed"] += 1
    return stats
