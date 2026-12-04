"""Single-certificate lints: Baseline Requirements style profile checks and expiry."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

from . import oids as O
from .rules import BR, CHECKS, REGISTRY, Finding, make, register
from .x509 import Certificate

DAY = 86400


@dataclass(slots=True)
class LintContext:
    now: datetime = field(default_factory=lambda: datetime.now(UTC))
    expiry_days: int = 30


def is_tls_leaf(c: Certificate) -> bool:
    if not c.is_ca:
        return True
    return bool((c.eku and O.EKU_SERVER_AUTH in c.eku) or (c.san and (c.san.dns or c.san.ip)))


def _ip(s: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(s.strip())
    except ValueError:
        return None


_LABEL = re.compile(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)")
INTERNAL_TLDS = {"local", "localhost", "internal", "lan", "corp", "home", "intranet", "localdomain", "private"}

# ---- Baseline Requirements style -------------------------------------------------------------


@register("TL001", "validity-too-long", "error", "cert", f"{BR} §6.3.2",
          "Subscriber certificates issued after 2020-09-01 must not be valid for more than 398 days.")
def validity_too_long(c, ctx):
    if is_tls_leaf(c):
        days = ((c.not_after - c.not_before).total_seconds() + 1) / DAY
        if days > 398:
            return f"validity is {days:.0f} days (limit 398)"


@register("TL002", "san-missing", "error", "cert", f"{BR} §7.1.2.7.12; RFC 9525 §6",
          "TLS clients match hostnames only against subjectAltName; a leaf without DNS or IP SANs matches nothing.")
def san_missing(c, ctx):
    if is_tls_leaf(c):
        if c.san is None:
            return "no subjectAltName extension"
        if not (c.san.dns or c.san.ip):
            return "subjectAltName has no dNSName or iPAddress entries"


@register("TL003", "cn-not-in-san", "warning", "cert", f"{BR} §7.1.4 (commonName)",
          "If a commonName is present it must repeat one of the subjectAltName values.")
def cn_not_in_san(c, ctx):
    if not is_tls_leaf(c) or c.san is None:
        return None
    dns = {d.lower().rstrip(".") for d in c.san.dns}
    ips = {str(_ip(i)) for i in c.san.ip}
    bad = [cn for cn in c.common_names if cn.lower().rstrip(".") not in dns and str(_ip(cn)) not in ips]
    return [f"CN {cn!r} is not in subjectAltName" for cn in bad]


@register("TL004", "wildcard-misuse", "error", "cert", f"{BR} §7.1.2.7.12 (Wildcard Domain Name); RFC 9525 §6.3",
          "A wildcard must be the whole left-most label, appear once, and cover at least a registrable domain.")
def wildcard_misuse(c, ctx):
    names = (c.san.dns if c.san else []) + [cn for cn in c.common_names if "*" in cn]
    out = []
    for n in dict.fromkeys(names):
        if "*" not in n:
            continue
        labels = n.split(".")
        if n.count("*") > 1 or labels[0] != "*":
            out.append(f"{n!r}: wildcard must be the entire left-most label")
        elif len(labels) < 3:
            out.append(f"{n!r}: wildcard directly under a top-level domain")
    return out


@register("TL005", "ip-in-cn", "warning", "cert", "RFC 9525 §6 (CN-IDs are not used); " + f"{BR} §7.1.4",
          "IP addresses belong in an iPAddress SAN. Clients do not read the CN, and many reject IPs there.")
def ip_in_cn(c, ctx):
    return [f"CN {cn!r} is an IP address" for cn in c.common_names if _ip(cn)]


@register("TL006", "rsa-key-too-small", "error", "cert", f"{BR} §6.1.5",
          "RSA keys must have a modulus of at least 2048 bits.")
def rsa_key_too_small(c, ctx):
    pk = c.public_key
    if pk.algorithm == "rsa" and pk.bits < 2048:
        return f"RSA modulus is {pk.bits} bits"


@register("TL007", "weak-ec-curve", "error", "cert", f"{BR} §6.1.5",
          "Only NIST P-256, P-384 and P-521 are allowed for ECDSA subscriber and CA keys.")
def weak_ec_curve(c, ctx):
    pk = c.public_key
    if pk.algorithm == "ec" and pk.curve not in O.BR_CURVES:
        return f"EC curve {pk.curve} is not P-256, P-384 or P-521"


@register("TL008", "weak-signature-hash", "error", "cert", f"{BR} §7.1.3.2; RFC 6194",
          "SHA-1, MD5 and MD2 signatures are forgeable or deprecated; use SHA-256 or stronger.")
def weak_signature_hash(c, ctx):
    _, h = O.SIG_ALGS.get(c.sig_oid, (None, None))
    if h in ("sha1", "md5", "md2"):
        return f"signed with {c.sig_name}"


@register("TL009", "serial-not-positive", "error", "cert", "RFC 5280 §4.1.2.2; " + f"{BR} §7.1",
          "The serial number must be a positive integer.")
def serial_not_positive(c, ctx):
    if c.serial <= 0:
        return f"serial number is {c.serial}"


@register("TL010", "serial-low-entropy", "warning", "cert", f"{BR} §7.1",
          "Serials must hold at least 64 bits of CSPRNG output. Heuristic: a serial shorter than 64 bits cannot.")
def serial_low_entropy(c, ctx):
    if c.serial > 0 and c.serial.bit_length() < 64:
        return f"serial is only {c.serial.bit_length()} bits long"


@register("TL011", "serial-too-long", "error", "cert", "RFC 5280 §4.1.2.2",
          "Conforming CAs must not use serial numbers longer than 20 octets.")
def serial_too_long(c, ctx):
    if c.serial_len > 20:
        return f"serial is {c.serial_len} octets"


@register("TL012", "leaf-is-ca", "error", "cert", f"{BR} §7.1.2.7.8; RFC 5280 §4.2.1.9",
          "A server certificate must have basicConstraints cA=FALSE, or it can issue certificates for any name.")
def leaf_is_ca(c, ctx):
    if c.is_ca and is_tls_leaf(c):
        return "basicConstraints CA:TRUE on a certificate with serverAuth or hostnames"


@register("TL013", "keyusage-key-mismatch", "error", "cert", "RFC 3279 §2.3.1; RFC 5480 §3; RFC 8410 §5",
          "keyUsage bits must be ones the key type can perform (no keyEncipherment for EC or Ed25519, no keyAgreement for RSA).")
def keyusage_key_mismatch(c, ctx):
    ku, alg = c.key_usage, c.public_key.algorithm
    if not ku:
        return None
    bad = {
        "rsa": {"keyAgreement", "encipherOnly", "decipherOnly"},
        "ec": {"keyEncipherment", "dataEncipherment"},
        "ed25519": {"keyEncipherment", "dataEncipherment", "keyAgreement", "encipherOnly", "decipherOnly"},
    }.get(alg, set()) & ku
    if bad:
        return f"{alg} key with keyUsage {', '.join(sorted(bad))}"


@register("TL014", "eku-missing-serverauth", "error", "cert", f"{BR} §7.1.2.7.10",
          "A TLS server certificate must carry extKeyUsage with id-kp-serverAuth.")
def eku_missing_serverauth(c, ctx):
    if is_tls_leaf(c):
        if c.eku is None:
            return "no extKeyUsage extension"
        if O.EKU_SERVER_AUTH not in c.eku:
            return "extKeyUsage does not include serverAuth"


@register("TL015", "leaf-missing-digitalsignature", "warning", "cert", f"{BR} §7.1.2.7.11; RFC 5246 §7.4.2",
          "ECDHE key exchange signs with the certificate key, so a leaf keyUsage needs digitalSignature.")
def leaf_missing_digitalsignature(c, ctx):
    if is_tls_leaf(c) and c.key_usage is not None and "digitalSignature" not in c.key_usage:
        return "keyUsage lacks digitalSignature"


@register("TL016", "not-v3", "error", "cert", "RFC 5280 §4.1.2.1; " + f"{BR} §7.1.1",
          "Certificates must be X.509 version 3; v1 and v2 cannot carry extensions.")
def not_v3(c, ctx):
    if c.version != 3:
        return f"certificate is version {c.version}"


@register("TL017", "ca-missing-keycertsign", "error", "cert", "RFC 5280 §4.2.1.3; " + f"{BR} §7.1.2.10.7",
          "A CA certificate must assert keyCertSign in keyUsage.")
def ca_missing_keycertsign(c, ctx):
    if c.is_ca and not is_tls_leaf(c) and (c.key_usage is None or "keyCertSign" not in c.key_usage):
        return "CA certificate without keyUsage keyCertSign"


@register("TL018", "ca-basicconstraints-not-critical", "warning", "cert", "RFC 5280 §4.2.1.9",
          "Conforming CAs must mark basicConstraints critical in CA certificates.")
def ca_bc_not_critical(c, ctx):
    ext = c.extensions.get(O.EXT_BC)
    if c.is_ca and ext and not ext.critical:
        return "basicConstraints is not marked critical"


@register("TL019", "ca-missing-ski", "warning", "cert", "RFC 5280 §4.2.1.2",
          "CA certificates must include subjectKeyIdentifier so path builders can find them.")
def ca_missing_ski(c, ctx):
    if c.is_ca and c.ski is None:
        return "CA certificate without subjectKeyIdentifier"


@register("TL020", "missing-aki", "warning", "cert", "RFC 5280 §4.2.1.1",
          "Every certificate except a self-signed root must include authorityKeyIdentifier.")
def missing_aki(c, ctx):
    if not c.self_issued and c.aki_keyid is None:
        return "no authorityKeyIdentifier keyIdentifier"


@register("TL021", "leaf-missing-aia", "warning", "cert", f"{BR} §7.1.2.7.7",
          "Subscriber certificates must carry authorityInformationAccess with a caIssuers URL so clients can fetch a missing intermediate.")
def leaf_missing_aia(c, ctx):
    if is_tls_leaf(c) and not any(m == O.AIA_CA_ISSUERS for m, _ in c.aia):
        return "no authorityInformationAccess caIssuers entry"


@register("TL022", "any-eku-in-leaf", "warning", "cert", f"{BR} §7.1.2.7.10",
          "anyExtendedKeyUsage must not appear in subscriber certificates.")
def any_eku_in_leaf(c, ctx):
    if is_tls_leaf(c) and c.eku and O.EKU_ANY in c.eku:
        return "extKeyUsage includes anyExtendedKeyUsage"


def _dns_problem(name: str) -> str | None:
    n = name[2:] if name.startswith("*.") else name
    if not n or len(name) > 253:
        return "empty or longer than 253 characters"
    if n.endswith("."):
        return "trailing dot"
    if "_" in n:
        return "underscore is not allowed"
    for label in n.split("."):
        if "*" in label:
            return None
        if not _LABEL.fullmatch(label):
            return f"bad label {label!r}"
    return None


@register("TL023", "invalid-dns-name", "error", "cert", f"{BR} §7.1.2.7.12; RFC 5280 §4.2.1.6; RFC 1034 §3.5",
          "dNSName SANs must use preferred name syntax: LDH labels of 1 to 63 characters, no underscores or trailing dots.")
def invalid_dns_name(c, ctx):
    out = []
    for n in c.san.dns if c.san else []:
        p = _dns_problem(n)
        if p:
            out.append(f"{n!r}: {p}")
    return out


@register("TL024", "internal-name", "warning", "cert", f"{BR} §4.2.2 and §7.1.2.7.12",
          "Publicly trusted certificates must not contain internal names, reserved TLDs, or private or reserved IP addresses.")
def internal_name(c, ctx):
    if c.san is None:
        return None
    out = []
    for n in c.san.dns:
        labels = n.rstrip(".").lower().split(".")
        if len(labels) == 1 or labels[-1] in INTERNAL_TLDS:
            out.append(f"internal name {n!r}")
    for ip in c.san.ip:
        a = _ip(ip.split("/")[0])
        if a and not a.is_global:
            out.append(f"non-public IP {ip}")
    return out


@register("TL025", "rsa-weak-exponent", "warning", "cert", f"{BR} §6.1.6",
          "The RSA public exponent must be odd and at least 3, and should be at least 65537.")
def rsa_weak_exponent(c, ctx):
    e = c.public_key.rsa_e
    if e is not None and (e % 2 == 0 or e < 65537):
        return f"RSA public exponent is {e}"


# ---- Expiry ---------------------------------------------------------------------------------

@register("TL030", "expired", "error", "cert", "RFC 5280 §4.1.2.5",
          "The certificate's notAfter is in the past; clients will reject it.")
def expired(c, ctx):
    if ctx.now > c.not_after:
        return f"expired {c.not_after:%Y-%m-%d} ({(ctx.now - c.not_after).days} days ago)"


@register("TL031", "not-yet-valid", "error", "cert", "RFC 5280 §4.1.2.5",
          "The certificate's notBefore is in the future; clients will reject it until then.")
def not_yet_valid(c, ctx):
    if ctx.now < c.not_before:
        return f"not valid until {c.not_before:%Y-%m-%d %H:%M}Z"


@register("TL032", "expires-soon", "warning", "cert", "Operational (configurable with --expiry-days)",
          "The certificate expires within the configured window; renew it before clients start failing.")
def expires_soon(c, ctx):
    left = (c.not_after - ctx.now).total_seconds() / DAY
    if 0 <= left <= ctx.expiry_days:
        return f"expires in {left:.0f} days ({c.not_after:%Y-%m-%d})"


def lint_certificate(c: Certificate, ctx: LintContext | None = None, file: str = "") -> list[Finding]:
    ctx = ctx or LintContext()
    out = []
    for lint_id, fn in CHECKS.items():
        if REGISTRY[lint_id].scope != "cert":
            continue
        res = fn(c, ctx)
        for msg in [res] if isinstance(res, str) else res or []:
            out.append(make(lint_id, msg, file=file, subject=c.label))
    return out
