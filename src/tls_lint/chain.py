"""Chain checks on a PEM bundle: order, linkage, path length and signatures."""

from __future__ import annotations

from dataclasses import dataclass, field

from .certlints import LintContext, lint_certificate
from .rules import Finding, declare, make
from .verify import HAS_CRYPTOGRAPHY, verify_signature
from .x509 import Certificate

declare("TL040", "chain-order", "warning", "chain", "RFC 8446 §4.4.2; RFC 5246 §7.4.2",
        "The server must send the leaf first, then each certificate directly certifying the one before it.")
declare("TL041", "aki-ski-mismatch", "error", "chain", "RFC 5280 §4.2.1.1 and §4.2.1.2",
        "The authorityKeyIdentifier of a certificate should equal the subjectKeyIdentifier of its issuer.")
declare("TL042", "issuer-dn-mismatch", "error", "chain", "RFC 5280 §6.1.3 (a)(4)",
        "A certificate's issuer name must equal the subject name of the certificate that signed it.")
declare("TL043", "missing-intermediate", "error", "chain", "RFC 8446 §4.4.2; " + "CA/B Forum BR §7.1.2.7.7",
        "A certificate's issuer is neither in the bundle nor self-signed, so clients without a cached intermediate cannot build a path.")
declare("TL044", "self-signed-leaf", "warning", "chain", "RFC 5280 §6.1",
        "The first certificate is self-signed and not a CA; browsers will not trust it without a manual exception.")
declare("TL045", "path-length-violation", "error", "chain", "RFC 5280 §4.2.1.9 and §6.1.4 (l)",
        "A CA certificate's pathLenConstraint allows fewer intermediates below it than the chain contains.")
declare("TL046", "bad-signature", "error", "chain", "RFC 5280 §6.1.3 (a)(1); RFC 8017 §8.2.2",
        "The certificate's signature does not verify with its issuer's public key.")
declare("TL047", "signature-not-checked", "info", "chain", "Tool limitation",
        "The signature algorithm is not verified by this tool (RSASSA-PSS, or ECDSA/Ed25519 without the optional cryptography backend).")
declare("TL048", "root-in-bundle", "info", "chain", "RFC 8446 §4.4.2",
        "A self-signed root is included; clients already hold trust anchors, so sending it only adds bytes.")
declare("TL049", "issuer-not-ca", "error", "chain", "RFC 5280 §6.1.4 (k)",
        "A certificate in the issuer position does not assert basicConstraints CA:TRUE.")


@dataclass(slots=True)
class ChainResult:
    certs: list[Certificate]
    issuers: list[int | None]  # index into certs (+ trust), -1 = self, None = not found
    findings: list[Finding] = field(default_factory=list)
    signatures: list[bool | None] = field(default_factory=list)


def analyze_chain(certs: list[Certificate], ctx: LintContext | None = None, file: str = "",
                  trust: list[Certificate] | None = None, cert_lints: bool = True) -> ChainResult:
    ctx = ctx or LintContext()
    pool = certs + (trust or [])
    n = len(certs)
    res = ChainResult(certs, [None] * n)
    add = res.findings.append

    def f(lint_id: str, msg: str, c: Certificate) -> None:
        add(make(lint_id, msg, file=file, subject=c.label))

    if cert_lints:
        for c in certs:
            res.findings.extend(lint_certificate(c, ctx, file))

    # A CA whose issuer is absent is normally anchored by the client's trust store. Only call it a gap
    # when the bundle or --trust already supplies a root, so the path was meant to be complete.
    complete = any(p.self_issued and p.is_ca for p in pool)
    for i, c in enumerate(certs):
        if c.self_issued:
            res.issuers[i] = -1
            continue
        by_dn = [j for j, p in enumerate(pool) if j != i and p.subject.key == c.issuer.key]
        by_aki = [j for j, p in enumerate(pool) if j != i and c.aki_keyid and p.ski == c.aki_keyid]
        if by_dn:
            j = next((j for j in by_dn if j in by_aki), by_dn[0])
            if c.aki_keyid and pool[j].ski and c.aki_keyid != pool[j].ski:
                f("TL041", f"AKI {c.aki_keyid.hex()[:16]} does not match issuer SKI {pool[j].ski.hex()[:16]}", c)
            res.issuers[i] = j
        elif by_aki:
            j = by_aki[0]
            f("TL042", f"issuer {c.issuer} does not match subject {pool[j].subject} of the key that issued it", c)
            res.issuers[i] = j
        elif not c.is_ca or complete:
            f("TL043", f"issuer {c.issuer} is not in the bundle", c)

    if any(j is not None and 0 <= j < n and j != i + 1 for i, j in enumerate(res.issuers)):
        f("TL040", "certificates are not in leaf-to-root order", certs[0])

    if n and certs[0].self_issued and not certs[0].is_ca:
        f("TL044", "first certificate is self-signed", certs[0])
    if n > 1:
        for c in certs:
            if c.self_issued and c.is_ca:
                f("TL048", "self-signed root included in bundle", c)

    for i, c in enumerate(certs):
        j = res.issuers[i]
        issuer = c if j == -1 else pool[j] if j is not None else None
        if issuer is None:
            res.signatures.append(None)
            continue
        if j != -1 and not issuer.is_ca:
            f("TL049", f"issuer {issuer.label!r} is not a CA", c)
        ok = verify_signature(c, issuer)
        res.signatures.append(ok)
        if ok is False:
            f("TL046", f"signature ({c.sig_name}) does not verify with {issuer.label!r}", c)
        elif ok is None:
            why = "no ECDSA/Ed25519 backend installed" if not HAS_CRYPTOGRAPHY else "algorithm not supported"
            f("TL047", f"{c.sig_name} signature not verified ({why})", c)

    # path length: walk up from the leaf
    walk, seen, i = [], set(), 0
    while n and i is not None and i not in seen and 0 <= i < len(pool):
        seen.add(i)
        walk.append(pool[i])
        nxt = res.issuers[i] if i < n else None
        i = None if nxt in (None, -1) else nxt
    for k, ca in enumerate(walk[1:], start=1):
        below = sum(1 for x in walk[1:k] if not x.self_issued)
        if ca.path_len is not None and below > ca.path_len:
            f("TL045", f"pathLenConstraint {ca.path_len} but {below} intermediate(s) below it", ca)
    return res
