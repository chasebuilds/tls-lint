"""Certificate signature verification.

RSA PKCS#1 v1.5 is implemented here with pow() and a strict DigestInfo parse
(RFC 8017 section 8.2.2). ECDSA and Ed25519 are delegated to the optional
``cryptography`` package; without it those signatures report ``None``
(not checked). RSASSA-PSS and anything else also report ``None``.
"""

from __future__ import annotations

import hashlib
import hmac

from . import asn1
from . import oids as O
from .x509 import Certificate, PublicKey


def _has_cryptography() -> bool:
    try:
        import cryptography  # noqa: F401
    except ImportError:
        return False
    return True


HAS_CRYPTOGRAPHY = _has_cryptography()


def rsa_pkcs1v15_verify(n: int, e: int, sig: bytes, msg: bytes, hash_name: str) -> bool:
    k = (n.bit_length() + 7) // 8
    if len(sig) != k or hash_name not in O.HASH_OIDS:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    if em[:2] != b"\x00\x01":
        return False
    sep = em.find(b"\x00", 2)
    if sep < 10 or em[2:sep] != b"\xff" * (sep - 2):
        return False
    try:
        parts = asn1.seq(asn1.parse_one(em[sep + 1:]), "DigestInfo")
        if len(parts) != 2:
            return False
        alg = asn1.seq(parts[0], "AlgorithmIdentifier")
        if not alg or asn1.decode_oid(alg[0]) != O.HASH_OIDS[hash_name]:
            return False
        if len(alg) > 2 or (len(alg) == 2 and not (alg[1].is_(asn1.NULL) and not alg[1].value)):
            return False
        digest = asn1.decode_octets(parts[1])
    except asn1.ParseError:
        return False
    return hmac.compare_digest(digest, hashlib.new(hash_name, msg).digest())


def _crypto_verify(pk: PublicKey, keytype: str, hash_name: str | None, sig: bytes, msg: bytes) -> bool | None:
    if not HAS_CRYPTOGRAPHY:
        return None
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519

    try:
        key = serialization.load_der_public_key(pk.raw)
    except (ValueError, TypeError):
        return None
    try:
        if keytype == "ecdsa" and isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, msg, ec.ECDSA(getattr(hashes, hash_name.upper())()))
        elif keytype == "ed25519" and isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(sig, msg)
        else:
            return False
    except InvalidSignature:
        return False
    return True


def verify_signature(cert: Certificate, issuer: Certificate) -> bool | None:
    """True if valid, False if invalid, None if the algorithm or backend is unavailable."""
    keytype, hash_name = O.SIG_ALGS.get(cert.sig_oid, (None, None))
    pk = issuer.public_key
    if keytype == "rsa":
        if pk.algorithm != "rsa":
            return False
        return rsa_pkcs1v15_verify(pk.rsa_n, pk.rsa_e, cert.signature, cert.tbs_raw, hash_name)
    if keytype == "ecdsa":
        return False if pk.algorithm != "ec" else _crypto_verify(pk, keytype, hash_name, cert.signature, cert.tbs_raw)
    if keytype == "ed25519":
        return False if pk.algorithm != "ed25519" else _crypto_verify(pk, keytype, None, cert.signature, cert.tbs_raw)
    return None
