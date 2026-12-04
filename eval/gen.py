"""Synthetic certificate, chain and config generator for tests and the eval.

Uses the ``cryptography`` package to mint a private test CA and leaf
certificates with deliberate defects. Keys live only in memory (or in a temp
dir the caller owns); nothing here is ever written next to the repo.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import random
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

NOW = dt.datetime(2026, 6, 1, 12, 0, tzinfo=dt.UTC)
SCT_OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def der_int(v: int) -> bytes:
    n = max(1, (v.bit_length() + 8) // 8) if v >= 0 else max(1, ((-v - 1).bit_length() + 8) // 8)
    return der(0x02, v.to_bytes(n, "big", signed=True))


def split_der(data: bytes) -> list[bytes]:
    """Split the contents of a constructed DER element into raw children."""
    out, pos = [], 0
    while pos < len(data):
        start = pos
        pos += 1
        ln = data[pos]
        pos += 1
        if ln & 0x80:
            k = ln & 0x7F
            ln = int.from_bytes(data[pos:pos + k], "big")
            pos += k
        pos += ln
        out.append(data[start:pos])
    return out


def contents(el: bytes) -> bytes:
    ln = el[1]
    if ln & 0x80:
        return el[2 + (ln & 0x7F):]
    return el[2:]


def sct_list(count: int, rng: random.Random) -> bytes:
    scts = b""
    for _ in range(count):
        sig = bytes(rng.getrandbits(8) for _ in range(70))
        body = (b"\x00" + bytes(rng.getrandbits(8) for _ in range(32)) + (1_700_000_000_000).to_bytes(8, "big")
                + b"\x00\x00" + b"\x04\x03" + len(sig).to_bytes(2, "big") + sig)
        scts += len(body).to_bytes(2, "big") + body
    return der(0x04, len(scts).to_bytes(2, "big") + scts)


def name(cn: str | None, org: str = "Example Test") -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.COUNTRY_NAME, "US"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)]
    if cn is not None:
        attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(attrs)


@dataclass
class Issued:
    cert: x509.Certificate
    key: object

    @property
    def der(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.DER)

    @property
    def pem(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.PEM)


@dataclass
class Factory:
    seed: int = 0
    rng: random.Random = field(init=False)
    keys: dict = field(init=False, default_factory=dict)

    def __post_init__(self):
        self.rng = random.Random(self.seed)
        self.root = self.make_ca("Example Test Root CA", None, key="ca_root", path_len=None)
        self.inter = self.make_ca("Example Test Issuing CA", self.root, key="ca_inter", path_len=0)

    def key(self, kind: str):
        if kind not in self.keys:
            if kind.startswith(("ca_", "rsa")) and kind not in ("rsa1024", "rsa_e3"):
                k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            elif kind == "rsa1024":
                k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
            elif kind == "rsa_e3":
                k = rsa.generate_private_key(public_exponent=3, key_size=2048)
            elif kind == "ec256":
                k = ec.generate_private_key(ec.SECP256R1())
            elif kind == "ec384":
                k = ec.generate_private_key(ec.SECP384R1())
            elif kind == "secp256k1":
                k = ec.generate_private_key(ec.SECP256K1())
            elif kind == "ed25519":
                k = ed25519.Ed25519PrivateKey.generate()
            else:
                raise KeyError(kind)
            self.keys[kind] = k
        return self.keys[kind]

    def serial(self) -> int:
        return self.rng.getrandbits(126) | (1 << 125)

    def make_ca(self, cn: str, issuer: Issued | None, key: str, path_len: int | None, bc_critical: bool = True,
                ku: bool = True, ski: bool = True, nc: bool = False) -> Issued:
        k = self.key(key)
        ikey = issuer.key if issuer else k
        b = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(issuer.cert.subject if issuer else name(cn))
             .public_key(k.public_key()).serial_number(self.serial())
             .not_valid_before(NOW - dt.timedelta(days=365)).not_valid_after(NOW + dt.timedelta(days=3650))
             .add_extension(x509.BasicConstraints(ca=True, path_length=path_len), critical=bc_critical))
        if ku:
            b = b.add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
        if ski:
            b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
        if issuer:
            b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ikey.public_key()), critical=False)
        if nc:
            b = b.add_extension(x509.NameConstraints([x509.DNSName("example.com")], [x509.IPAddress(ipaddress.ip_network("10.0.0.0/8"))]), critical=True)
        return Issued(b.sign(ikey, self._hash(ikey, "sha256")), k)

    @staticmethod
    def _hash(key, h):
        if isinstance(key, ed25519.Ed25519PrivateKey):
            return None
        return {"sha1": hashes.SHA1(), "sha256": hashes.SHA256(), "sha384": hashes.SHA384()}[h]

    def leaf(self, cn: str | None = "www.example.com", sans: list[str] | None = None, key: str = "rsa",
             days: int = 90, start: int = -1, sig_hash: str = "sha256", ca: bool | None = False, path_len=None,
             ku: str | None = "auto", eku: list | None = None, aia: bool = True, ski: bool = True, aki: bool = True,
             serial: int | None = None, issuer: Issued | None = None, sct: int = 2, crl: bool = True,
             pss: bool = False, aki_override: bytes | None = None, issuer_name: x509.Name | None = None,
             self_signed: bool = False) -> Issued:
        issuer = issuer or self.inter
        k = self.key(key)
        ikey = k if self_signed else issuer.key
        sans = ["www.example.com", "example.com"] if sans is None else sans
        subj = name(cn, "Example Leaf")
        b = (x509.CertificateBuilder().subject_name(subj)
             .issuer_name(subj if self_signed else issuer_name or issuer.cert.subject)
             .public_key(k.public_key()).serial_number(serial or self.serial())
             .not_valid_before(NOW + dt.timedelta(days=start)).not_valid_after(NOW + dt.timedelta(days=start + days)))
        if ca is not None:
            b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=path_len if ca else None), critical=True)
        if sans:
            gns = []
            for s in sans:
                if s.startswith("ip:"):
                    gns.append(x509.IPAddress(ipaddress.ip_address(s[3:])))
                elif s.startswith("email:"):
                    gns.append(x509.RFC822Name(s[6:]))
                elif s.startswith("uri:"):
                    gns.append(x509.UniformResourceIdentifier(s[4:]))
                else:
                    gns.append(x509.DNSName(s))
            b = b.add_extension(x509.SubjectAlternativeName(gns), critical=cn is None)
        if ku == "auto":
            ku = "ds,ke" if key.startswith("rsa") else "ds"
        if ku:
            flags = set(ku.split(","))
            b = b.add_extension(x509.KeyUsage("ds" in flags, False, "ke" in flags, "de" in flags, "ka" in flags,
                                              "cs" in flags, False, False, False), critical=True)
        eku = [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH] if eku is None else eku
        if eku:
            b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
        if ski:
            b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
        if aki and not self_signed:
            akid = (x509.AuthorityKeyIdentifier(aki_override, None, None) if aki_override
                    else x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()))
            b = b.add_extension(akid, critical=False)
        if aia:
            b = b.add_extension(x509.AuthorityInformationAccess([
                x509.AccessDescription(x509.oid.AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier("http://ocsp.example.com")),
                x509.AccessDescription(x509.oid.AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier("http://ca.example.com/issuing.crt")),
            ]), critical=False)
        if crl:
            b = b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                [x509.UniformResourceIdentifier("http://crl.example.com/issuing.crl")], None, None, None)]), critical=False)
        b = b.add_extension(x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier("2.23.140.1.2.1"), None)]), critical=False)
        if sct:
            b = b.add_extension(x509.UnrecognizedExtension(SCT_OID, sct_list(sct, self.rng)), critical=False)
        if pss:
            cert = b.sign(ikey, hashes.SHA256(), rsa_padding=padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.DIGEST_LENGTH))
        else:
            cert = b.sign(ikey, self._hash(ikey, sig_hash))
        return Issued(cert, k)

    # ---- raw re-signing for defects the builder refuses -----------------------------------

    def resign(self, issued: Issued, signer, mutate, sha1: bool = False) -> bytes:
        """Rewrite TBSCertificate fields with ``mutate(list_of_raw_fields)`` and re-sign with RSA PKCS#1 v1.5."""
        top = split_der(contents(issued.der))
        fields = mutate(split_der(contents(top[0])))
        alg = top[1]
        if sha1:
            alg = bytes.fromhex("300d06092a864886f70d0101050500")
            fields[2] = alg
        tbs = der(0x30, b"".join(fields))
        sig = signer.sign(tbs, padding.PKCS1v15(), hashes.SHA1() if sha1 else hashes.SHA256())
        return der(0x30, tbs + alg + der(0x03, b"\x00" + sig))

    def sha1_signed(self) -> bytes:
        return self.resign(self.leaf(), self.inter.key, lambda f: f, sha1=True)

    def with_serial(self, value: int) -> bytes:
        base = self.leaf()

        def mutate(fields):
            fields[1] = der_int(value)
            return fields
        return self.resign(base, self.inter.key, mutate)

    def v1(self) -> bytes:
        base = self.leaf()
        return self.resign(base, self.inter.key, lambda f: [x for x in f[1:] if x[0] != 0xA3])


def tamper_signature(der_bytes: bytes) -> bytes:
    b = bytearray(der_bytes)
    b[-5] ^= 0x01
    return bytes(b)


def pem(ders: list[bytes]) -> bytes:
    import base64
    out = b""
    for d in ders:
        body = base64.encodebytes(d).replace(b"\n", b"")
        out += b"-----BEGIN CERTIFICATE-----\n" + b"\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + b"\n-----END CERTIFICATE-----\n"
    return out


# ---- labelled corpora for the eval -------------------------------------------------------

E = ExtendedKeyUsageOID


def cert_cases(f: Factory) -> list[tuple[str, callable, set[str]]]:
    """(case name, zero-arg builder returning DER, expected lint ids)."""
    L = f.leaf
    return [
        ("clean-rsa", lambda: L().der, set()),
        ("clean-ec256", lambda: L(key="ec256").der, set()),
        ("clean-ec384", lambda: L(key="ec384").der, set()),
        ("clean-ed25519-mixed-san", lambda: L(key="ed25519", sans=["www.example.com", "email:admin@example.com", "uri:https://www.example.com/"]).der, set()),
        ("doc-range-ip", lambda: L(key="ec384", sans=["www.example.com", "ip:203.0.113.10"]).der, {"TL024"}),
        ("clean-wildcard", lambda: L(cn="*.example.com", sans=["*.example.com", "example.com"]).der, set()),
        ("clean-ca", lambda: f.make_ca("Example Test Sub CA", f.root, "ca_inter", 0).der, set()),
        ("clean-ca-constrained", lambda: f.make_ca("Example Constrained CA", f.root, "ca_inter", 0, nc=True).der, set()),
        ("boundary-397-days", lambda: L(days=397).der, set()),
        ("boundary-64-bit-serial", lambda: L(serial=1 << 63).der, set()),
        ("boundary-cn-case", lambda: L(cn="WWW.Example.com").der, set()),
        ("validity-too-long", lambda: L(days=500).der, {"TL001"}),
        ("san-missing", lambda: L(sans=[]).der, {"TL002"}),
        ("cn-not-in-san", lambda: L(cn="other.example.com").der, {"TL003"}),
        ("wildcard-partial", lambda: L(cn=None, sans=["w*.example.com"]).der, {"TL004"}),
        ("wildcard-tld", lambda: L(cn=None, sans=["*.com"]).der, {"TL004"}),
        ("ip-in-cn", lambda: L(cn="203.0.113.7", sans=["www.example.com"]).der, {"TL005", "TL003"}),
        ("rsa-1024", lambda: L(key="rsa1024").der, {"TL006"}),
        ("weak-curve", lambda: L(key="secp256k1").der, {"TL007"}),
        ("sha1-sig", lambda: f.sha1_signed(), {"TL008"}),
        ("serial-zero", lambda: f.with_serial(0), {"TL009"}),
        ("serial-negative", lambda: f.with_serial(-12345), {"TL009"}),
        ("serial-low-entropy", lambda: L(serial=f.rng.randrange(1, 1 << 40)).der, {"TL010"}),
        ("serial-too-long", lambda: f.with_serial(1 << 170), {"TL011"}),
        ("leaf-is-ca", lambda: L(ca=True).der, {"TL012"}),
        ("ec-keyencipherment", lambda: L(key="ec256", ku="ds,ke").der, {"TL013"}),
        ("rsa-keyagreement", lambda: L(ku="ds,ka").der, {"TL013"}),
        ("eku-missing", lambda: L(eku=[]).der, {"TL014"}),
        ("eku-clientauth-only", lambda: L(eku=[E.CLIENT_AUTH]).der, {"TL014"}),
        ("ku-no-digitalsignature", lambda: L(ku="ke").der, {"TL015"}),
        ("version-1", lambda: f.v1(), {"TL016", "TL002", "TL014", "TL020", "TL021"}),
        ("ca-no-keycertsign", lambda: f.make_ca("Example Bad CA", f.root, "ca_inter", 0, ku=False).der, {"TL017"}),
        ("ca-bc-not-critical", lambda: f.make_ca("Example Bad CA", f.root, "ca_inter", 0, bc_critical=False).der, {"TL018"}),
        ("ca-no-ski", lambda: f.make_ca("Example Bad CA", f.root, "ca_inter", 0, ski=False).der, {"TL019"}),
        ("aki-missing", lambda: L(aki=False).der, {"TL020"}),
        ("aia-missing", lambda: L(aia=False).der, {"TL021"}),
        ("any-eku", lambda: L(eku=[E.SERVER_AUTH, x509.ObjectIdentifier("2.5.29.37.0")]).der, {"TL022"}),
        ("dns-underscore", lambda: L(sans=["www.example.com", "bad_host.example.com"]).der, {"TL023"}),
        ("dns-bad-label", lambda: L(sans=["www.example.com", "-x.example.com"]).der, {"TL023"}),
        ("internal-name", lambda: L(sans=["www.example.com", "intranet.local"]).der, {"TL024"}),
        ("private-ip", lambda: L(sans=["www.example.com", "ip:10.1.2.3"]).der, {"TL024"}),
        ("rsa-e3", lambda: L(key="rsa_e3").der, {"TL025"}),
        ("expired", lambda: L(start=-120, days=90).der, {"TL030"}),
        ("not-yet-valid", lambda: L(start=10, days=90).der, {"TL031"}),
        ("expires-soon", lambda: L(start=-80, days=90).der, {"TL032"}),
    ]


def chain_cases(f: Factory) -> list[tuple[str, callable, set[str]]]:
    """(case name, builder returning list of DER in bundle order, expected chain lint ids)."""
    i, r = f.inter, f.root

    def ec_chain():
        ca = f.make_ca("Example Test EC CA", r, "ec384", 0)
        return [f.leaf(key="ec256", issuer=ca).der, ca.der]

    def pathlen():
        sub = f.make_ca("Example Test Sub CA", i, "ca_sub", None)
        return [f.leaf(issuer=sub).der, sub.der, i.der]

    def not_ca():
        mid = f.leaf(cn="mid.example.com", key="rsa2")
        return [f.leaf(issuer=mid).der, mid.der, i.der]

    return [
        ("clean", lambda: [f.leaf().der, i.der], set()),
        ("clean-ec", ec_chain, set()),
        ("with-root", lambda: [f.leaf().der, i.der, r.der], {"TL048"}),
        ("order-wrong", lambda: [i.der, f.leaf().der], {"TL040"}),
        ("aki-mismatch", lambda: [f.leaf(aki_override=bytes(f.rng.getrandbits(8) for _ in range(20))).der, i.der], {"TL041"}),
        ("issuer-dn-mismatch", lambda: [f.leaf(issuer_name=name("Example Renamed CA")).der, i.der], {"TL042"}),
        ("missing-intermediate", lambda: [f.leaf().der], {"TL043"}),
        ("gap", lambda: [f.leaf().der, r.der], {"TL043", "TL048"}),
        ("self-signed-leaf", lambda: [f.leaf(self_signed=True).der], {"TL044"}),
        ("path-length", pathlen, {"TL045"}),
        ("bad-signature", lambda: [tamper_signature(f.leaf().der), i.der], {"TL046"}),
        ("pss-signature", lambda: [f.leaf(pss=True).der, i.der], {"TL047"}),
        ("issuer-not-ca", not_ca, {"TL049", "TL045"}),
    ]


MOZ_INTERMEDIATE = ("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:"
                    "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
                    "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305")


def nginx_conf(protocols="TLSv1.2 TLSv1.3", ciphers=MOZ_INTERMEDIATE, hsts="max-age=63072000", stapling=True, cert=True) -> str:
    lines = ["http {", "  server {", "    listen 443 ssl;", "    server_name www.example.com;"]
    if cert:
        lines += ["    ssl_certificate /etc/ssl/example/fullchain.pem;", "    ssl_certificate_key /etc/ssl/example/server.key;"]
    if protocols:
        lines.append(f"    ssl_protocols {protocols};")
    if ciphers:
        lines.append(f"    ssl_ciphers {ciphers};")
    lines.append("    ssl_prefer_server_ciphers off;")
    if stapling:
        lines += ["    ssl_stapling on;", "    ssl_stapling_verify on;"]
    if hsts:
        lines.append(f'    add_header Strict-Transport-Security "{hsts}" always;')
    lines += ["  }", "}"]
    return "\n".join(lines) + "\n"


def apache_conf(protocols="-all +TLSv1.2 +TLSv1.3", ciphers=MOZ_INTERMEDIATE, hsts="max-age=63072000", stapling=True,
                cert=True, compression=False) -> str:
    lines = ["<VirtualHost *:443>", "  ServerName www.example.com", "  SSLEngine on"]
    if cert:
        lines += ["  SSLCertificateFile /etc/ssl/example/fullchain.pem", "  SSLCertificateKeyFile /etc/ssl/example/server.key"]
    if protocols:
        lines.append(f"  SSLProtocol {protocols}")
    if ciphers:
        lines.append(f"  SSLCipherSuite {ciphers}")
    lines.append("  SSLHonorCipherOrder off")
    if compression:
        lines.append("  SSLCompression on")
    if hsts:
        lines.append(f'  Header always set Strict-Transport-Security "{hsts}"')
    lines.append("</VirtualHost>")
    if stapling:
        lines.insert(0, "SSLUseStapling On")
    return "\n".join(lines) + "\n"


def config_cases() -> list[tuple[str, str, str, set[str]]]:
    """(case name, dialect, text, expected lint ids)."""
    out = []
    for kind, mk in (("nginx", nginx_conf), ("apache", apache_conf)):
        tls10 = "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3" if kind == "nginx" else "all -SSLv3"
        ssl3 = "SSLv3 TLSv1.2 TLSv1.3" if kind == "nginx" else "-all +SSLv3 +TLSv1.2 +TLSv1.3"
        no13 = "TLSv1.2" if kind == "nginx" else "-all +TLSv1.2"
        out += [
            (f"{kind}-clean", kind, mk(), set()),
            (f"{kind}-tls10", kind, mk(protocols=tls10), {"TL060"}),
            (f"{kind}-sslv3", kind, mk(protocols=ssl3), {"TL061"}),
            (f"{kind}-rc4", kind, mk(ciphers=MOZ_INTERMEDIATE + ":RC4-SHA"), {"TL062"}),
            (f"{kind}-3des", kind, mk(ciphers=MOZ_INTERMEDIATE + ":ECDHE-RSA-DES-CBC3-SHA"), {"TL062"}),
            (f"{kind}-null-export", kind, mk(ciphers=MOZ_INTERMEDIATE + ":eNULL:EXP"), {"TL062"}),
            (f"{kind}-cbc", kind, mk(ciphers=MOZ_INTERMEDIATE + ":ECDHE-RSA-AES128-SHA256"), {"TL063"}),
            (f"{kind}-cbc-only", kind, mk(ciphers="ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES256-SHA384"), {"TL063", "TL064"}),
            (f"{kind}-no-fs", kind, mk(ciphers=MOZ_INTERMEDIATE + ":AES128-GCM-SHA256"), {"TL065"}),
            (f"{kind}-no-hsts", kind, mk(hsts=None), {"TL066"}),
            (f"{kind}-short-hsts", kind, mk(hsts="max-age=3600"), {"TL067"}),
            (f"{kind}-no-cert", kind, mk(cert=False), {"TL068"}),
            (f"{kind}-no-stapling", kind, mk(stapling=False), {"TL069"}),
            (f"{kind}-no-tls13", kind, mk(protocols=no13), {"TL070"}),
            # keyword strings: HIGH expands to CBC suites inside OpenSSL; the token linter cannot see that (known FN)
            (f"{kind}-high-keyword", kind, mk(ciphers="HIGH:!aNULL:!MD5"), {"TL063"}),
            (f"{kind}-cipherlist-style", kind, mk(ciphers="EECDH+AESGCM:EDH+AESGCM:AES256+EECDH:AES256+EDH"), {"TL063"}),
        ]
    out.append(("apache-compression", "apache", apache_conf(compression=True), {"TL071"}))
    return out
