"""Static TLS lint for nginx and Apache httpd configuration files.

The cipher checks work on the configured OpenSSL cipher string, token by
token. They do not expand keywords like HIGH or DEFAULT the way OpenSSL would,
so they flag what is written, not every suite a given OpenSSL build would pick.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from . import asn1
from .rules import MOZ, Finding, declare, make
from .x509 import load_certificates

declare("TL060", "legacy-tls-version", "error", "config", f"RFC 8996; {MOZ}",
        "TLS 1.0 and 1.1 are deprecated; Mozilla intermediate allows only TLS 1.2 and 1.3.")
declare("TL061", "ssl-protocol-enabled", "error", "config", "RFC 7568; RFC 6176",
        "SSLv2 and SSLv3 are broken (DROWN, POODLE) and must never be enabled.")
declare("TL062", "weak-cipher", "error", "config", f"{MOZ}; RFC 7465; RFC 7525 §4.1",
        "RC4, 3DES, single DES, NULL, EXPORT, anonymous and MD5 suites are excluded by every Mozilla profile.")
declare("TL063", "cbc-cipher", "warning", "config", MOZ,
        "CBC-mode suites are absent from Mozilla intermediate and modern; prefer AES-GCM and ChaCha20-Poly1305.")
declare("TL064", "no-aead-cipher", "error", "config", f"{MOZ}; RFC 9325 §4.2",
        "The TLS 1.2 cipher list contains no AEAD suite, so every TLS 1.2 connection uses CBC or worse.")
declare("TL065", "no-forward-secrecy", "warning", "config", f"{MOZ}; RFC 9325 §4.1",
        "Static-RSA key exchange suites lack forward secrecy; Mozilla intermediate uses only ECDHE and DHE.")
declare("TL066", "hsts-missing", "warning", "config", f"RFC 6797; {MOZ}",
        "No Strict-Transport-Security header is set, so the first request can be downgraded to HTTP.")
declare("TL067", "hsts-short-max-age", "warning", "config", "RFC 6797 §6.1.1; hstspreload.org requirements",
        "HSTS max-age under one year (31536000) gives weak protection; Mozilla recommends two years.")
declare("TL068", "cert-chain-missing", "error", "config", "RFC 8446 §4.4.2; nginx ssl_certificate docs; Apache SSLCertificateFile docs",
        "No certificate file is configured, or the referenced file holds only the leaf without intermediates.")
declare("TL069", "ocsp-stapling-off", "info", "config", f"RFC 6066 §8; {MOZ}",
        "OCSP stapling is not enabled. Mozilla configs enable it; it only matters if your CA still runs OCSP.")
declare("TL070", "tls13-disabled", "warning", "config", f"RFC 8446; {MOZ}",
        "The protocol list is set but omits TLS 1.3, which both Mozilla intermediate and modern enable.")
declare("TL071", "tls-compression", "error", "config", "RFC 7457 §2.6 (CRIME)",
        "TLS-level compression leaks secrets through the CRIME attack.")

ALL_PROTOCOLS = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
NGINX_DEFAULT = {"TLSv1.2", "TLSv1.3"}  # nginx 1.23.4+
APACHE_ALL = {"SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}


@dataclass(slots=True)
class TlsContext:
    kind: str
    label: str
    line: int
    protocols: set[str] | None = None
    protocols_line: int | None = None
    protocols_note: str = ""
    ciphers: str | None = None
    ciphers_line: int | None = None
    hsts: str | None = None
    stapling: bool = False
    cert_file: str | None = None
    chain_file: str | None = None
    compression: bool = False
    extra: dict = field(default_factory=dict)


# ---- nginx --------------------------------------------------------------------------------

@dataclass(slots=True)
class Node:
    name: str
    args: list[str]
    line: int
    children: list[Node] | None = None


def _nginx_tokens(text: str):
    i, line, n = 0, 1, len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
        elif ch.isspace():
            i += 1
        elif ch == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif ch in "{};":
            yield ch, line
            i += 1
        elif ch in "\"'":
            j, buf = i + 1, []
            while j < n and text[j] != ch:
                if text[j] == "\\" and j + 1 < n:
                    j += 1
                if text[j] == "\n":
                    line += 1
                buf.append(text[j])
                j += 1
            yield "".join(buf), line
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in "{};\"'":
                j += 1
            yield text[i:j], line
            i = j


def parse_nginx(text: str) -> list[Node]:
    root: list[Node] = []
    stack = [root]
    cur: list[tuple[str, int]] = []
    for tok, line in _nginx_tokens(text):
        if tok == ";":
            if cur:
                stack[-1].append(Node(cur[0][0], [t for t, _ in cur[1:]], cur[0][1]))
            cur = []
        elif tok == "{":
            name, ln = cur[0] if cur else ("", line)
            node = Node(name, [t for t, _ in cur[1:]], ln, [])
            stack[-1].append(node)
            stack.append(node.children)
            cur = []
        elif tok == "}":
            if len(stack) > 1:
                stack.pop()
            cur = []
        else:
            cur.append((tok, line))
    return root


def _walk(nodes: list[Node]):
    for nd in nodes:
        yield nd
        if nd.children:
            yield from _walk(nd.children)


def _directives(nodes: list[Node]) -> dict[str, Node]:
    return {nd.name: nd for nd in nodes if nd.children is None}


def nginx_contexts(text: str, label: str) -> list[TlsContext]:
    tree = parse_nginx(text)
    http = next((nd for nd in _walk(tree) if nd.name == "http" and nd.children is not None), None)
    inherited = {**_directives(tree), **(_directives(http.children) if http else {})}
    servers = [nd for nd in _walk(tree) if nd.name == "server" and nd.children is not None]
    if not servers and any(k.startswith("ssl_") for k in inherited):
        servers = [Node("(file)", [], 1, tree)]
    out = []
    for srv in servers:
        own = _directives(srv.children)
        d = {**inherited, **own}
        listens_ssl = any("ssl" in nd.args for nd in srv.children if nd.name == "listen")
        if not (listens_ssl or "ssl_certificate" in d or d.get("ssl", Node("", ["off"], 0)).args == ["on"]):
            continue
        name = own.get("server_name")
        ctx = TlsContext("nginx", f"server {' '.join(name.args) if name else '(unnamed)'}", srv.line)
        if "ssl_protocols" in d:
            ctx.protocols, ctx.protocols_line = set(d["ssl_protocols"].args), d["ssl_protocols"].line
        else:
            ctx.protocols, ctx.protocols_note = set(NGINX_DEFAULT), "default"
        if "ssl_ciphers" in d:
            ctx.ciphers, ctx.ciphers_line = " ".join(d["ssl_ciphers"].args), d["ssl_ciphers"].line
        headers = [nd for nd in _walk(srv.children) if nd.name == "add_header"]
        if not headers and http:
            headers = [nd for nd in http.children if nd.name == "add_header"]
        for h in headers:
            if h.args and h.args[0].lower() == "strict-transport-security":
                ctx.hsts = " ".join(h.args[1:2])
        ctx.stapling = d.get("ssl_stapling", Node("", ["off"], 0)).args == ["on"]
        if "ssl_certificate" in d and d["ssl_certificate"].args:
            ctx.cert_file = d["ssl_certificate"].args[0]
        out.append(ctx)
    return out


# ---- Apache -------------------------------------------------------------------------------

def _apache_lines(text: str):
    buf, start = "", 0
    for no, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not buf:
            start = no
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        s, buf = (buf + s).strip(), ""
        if s and not s.startswith("#"):
            yield start, s


def _split(s: str) -> list[str]:
    return [a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', s)]


def apache_protocols(args: list[str]) -> set[str]:
    out: set[str] = set()
    for a in args:
        sign, name = (a[0], a[1:]) if a[:1] in "+-" else ("+", a)
        names = APACHE_ALL if name.lower() == "all" else {p for p in ALL_PROTOCOLS if p.lower() == name.lower()}
        out = out - names if sign == "-" else out | names
    return out


def apache_contexts(text: str, label: str) -> list[TlsContext]:
    glob: dict[str, tuple[int, list[str]]] = {}
    vhosts: list[tuple[int, str, dict]] = []
    cur = None
    for line, s in _apache_lines(text):
        if s.lower().startswith("<virtualhost"):
            cur = {}
            vhosts.append((line, s.strip("<>").split(None, 1)[-1], cur))
            continue
        if s.lower().startswith("</virtualhost"):
            cur = None
            continue
        if s.startswith("<"):
            continue
        parts = _split(s)
        key = parts[0].lower()
        target = cur if cur is not None else glob
        if key == "header" and any(p.lower() == "strict-transport-security" for p in parts):
            target["hsts"] = (line, parts)
        else:
            target[key] = (line, parts[1:])
    if not vhosts and "sslengine" in glob:
        vhosts = [(1, "(file)", {})]
    out = []
    for line, name, own in vhosts:
        d = {**glob, **own}
        if [a.lower() for a in d.get("sslengine", (0, ["off"]))[1][:1]] != ["on"] and not any(k.startswith("sslcertificate") for k in d):
            continue
        sn = d.get("servername")
        ctx = TlsContext("apache", f"VirtualHost {name}" + (f" ({sn[1][0]})" if sn and sn[1] else ""), line)
        if "sslprotocol" in d:
            ctx.protocols_line, args = d["sslprotocol"]
            ctx.protocols = apache_protocols(args)
        else:
            ctx.protocols, ctx.protocols_note = apache_protocols(["all", "-SSLv3"]), "default 'all -SSLv3'"
        if "sslciphersuite" in d:
            ctx.ciphers_line, args = d["sslciphersuite"]
            if len(args) == 2 and args[0].upper() in ("SSL", "TLSV1.3"):
                ctx.ciphers = args[1] if args[0].upper() == "SSL" else None
            else:
                ctx.ciphers = " ".join(args)
        if "hsts" in d:
            parts = d["hsts"][1]
            idx = next(i for i, p in enumerate(parts) if p.lower() == "strict-transport-security")
            ctx.hsts = parts[idx + 1] if idx + 1 < len(parts) else ""
        ctx.stapling = [a.lower() for a in d.get("sslusestapling", (0, ["off"]))[1][:1]] == ["on"]
        ctx.compression = [a.lower() for a in d.get("sslcompression", (0, ["off"]))[1][:1]] == ["on"]
        if "sslcertificatefile" in d and d["sslcertificatefile"][1]:
            ctx.cert_file = d["sslcertificatefile"][1][0]
        if "sslcertificatechainfile" in d and d["sslcertificatechainfile"][1]:
            ctx.chain_file = d["sslcertificatechainfile"][1][0]
        out.append(ctx)
    return out


# ---- cipher analysis -----------------------------------------------------------------------

_WEAK = [("RC4", "RC4"), ("3DES", "3DES"), ("DES-CBC3", "3DES"), ("DES-CBC-", "DES"), ("NULL", "NULL"),
         ("EXPORT", "EXPORT"), ("EXP-", "EXPORT"), ("MD5", "MD5"), ("ADH-", "anonymous"), ("AECDH-", "anonymous")]
_WEAK_KEYWORDS = {"RC4": "RC4", "3DES": "3DES", "DES": "DES", "ENULL": "NULL", "NULL": "NULL", "ANULL": "anonymous",
                  "EXP": "EXPORT", "EXPORT": "EXPORT", "LOW": "LOW", "MEDIUM": "MEDIUM", "MD5": "MD5", "ADH": "anonymous",
                  "AECDH": "anonymous", "ALL": "ALL includes 3DES, CBC and static-RSA suites"}
_AEAD = ("GCM", "CHACHA20", "CCM", "POLY1305")
_BROAD = {"HIGH", "DEFAULT", "ALL", "ECDHE", "EECDH", "EDH", "DHE", "KEECDH", "KEDH", "AESGCM", "CHACHA20", "SECURE"}
_FS_PREFIX = ("ECDHE", "DHE", "EDH", "EECDH", "TLS_", "ADH", "AECDH")


def analyze_ciphers(cipher_string: str) -> dict[str, list[str]]:
    toks = [t for t in re.split(r"[:,\s]+", cipher_string) if t]
    excluded = {t[1:].upper() for t in toks if t[0] in "!-"}
    positive = [t.lstrip("+") for t in toks if t[0] not in "!-" and not t.startswith("@")]
    weak, cbc, nofs, aead, broad = [], [], [], False, False
    for t in positive:
        up = t.upper()
        segs = up.split("+")
        named = "-" in up and "+" not in up and not up.startswith("TLS_")
        hit = next((why for pat, why in _WEAK if pat in up and named), None)
        if hit is None:
            hit = next((_WEAK_KEYWORDS[s] for s in segs if s in _WEAK_KEYWORDS), None)
        if hit:
            weak.append(f"{t} ({hit})")
            continue
        if any(a in up for a in _AEAD):
            aead = True
        elif named and any(x in up for x in ("AES", "CAMELLIA", "ARIA", "SEED", "IDEA")):
            cbc.append(t)
        elif not named and any(s in ("AES", "AES128", "AES256", "CAMELLIA", "SHA1", "SHA", "SHA256", "SHA384") for s in segs):
            cbc.append(t)
        if any(s in _BROAD for s in segs):
            broad = True
        if (named and not up.startswith(_FS_PREFIX)) or "KRSA" in segs:
            nofs.append(t)
    if broad and positive and "ANULL" not in excluded and not any("ANULL" in w.upper() for w in weak):
        if any(s in ("HIGH", "ALL", "DEFAULT") for t in positive for s in t.upper().split("+")):
            weak.append("HIGH/ALL/DEFAULT without !aNULL (anonymous suites)")
    return {"weak": weak, "cbc": cbc, "nofs": nofs, "aead": [] if not (aead or broad) else ["yes"]}


_MAXAGE = re.compile(r"max-age\s*=\s*\"?(\d+)", re.I)


def _chain_file_problem(path: str | None, base: Path) -> str | None:
    if not path:
        return None
    p = (base / path) if not Path(path).is_absolute() else Path(path)
    try:
        if not p.is_file():
            return None
        certs = load_certificates(p.read_bytes())
    except (OSError, asn1.ParseError):
        return None
    if len(certs) == 1 and not certs[0].self_issued:
        return f"{path} holds only the leaf certificate; append the intermediate(s)"
    return None


def lint_context(ctx: TlsContext, file: str, base: Path) -> list[Finding]:
    out: list[Finding] = []

    def f(lint_id: str, msg: str, line: int | None = None) -> None:
        out.append(make(lint_id, msg, file=file, line=line or ctx.line, subject=ctx.label))

    proto = ctx.protocols or set()
    note = f" ({ctx.protocols_note})" if ctx.protocols_note else ""
    legacy = sorted(proto & {"TLSv1", "TLSv1.1"})
    if legacy:
        f("TL060", f"{', '.join(legacy)} enabled{note}", ctx.protocols_line)
    ssl = sorted(proto & {"SSLv2", "SSLv3"})
    if ssl:
        f("TL061", f"{', '.join(ssl)} enabled{note}", ctx.protocols_line)
    if not ctx.protocols_note and "TLSv1.3" not in proto:
        f("TL070", "TLS 1.3 is not in the protocol list", ctx.protocols_line)
    if ctx.ciphers:
        a = analyze_ciphers(ctx.ciphers)
        for w in a["weak"]:
            f("TL062", f"weak cipher {w}", ctx.ciphers_line)
        if a["cbc"]:
            f("TL063", f"CBC suites: {', '.join(a['cbc'][:6])}" + (" ..." if len(a["cbc"]) > 6 else ""), ctx.ciphers_line)
        if not a["aead"]:
            f("TL064", "no AES-GCM or ChaCha20-Poly1305 suite in the cipher list", ctx.ciphers_line)
        if a["nofs"]:
            f("TL065", f"static RSA key exchange: {', '.join(a['nofs'][:6])}", ctx.ciphers_line)
    if ctx.hsts is None:
        f("TL066", "no Strict-Transport-Security header")
    else:
        m = _MAXAGE.search(ctx.hsts)
        age = int(m.group(1)) if m else 0
        if age < 31536000:
            f("TL067", f"HSTS max-age is {age}")
    if not ctx.cert_file:
        f("TL068", "no certificate file configured")
    else:
        problem = None if ctx.chain_file else _chain_file_problem(ctx.cert_file, base)
        if problem:
            f("TL068", problem)
    if not ctx.stapling:
        f("TL069", "OCSP stapling is off")
    if ctx.compression:
        f("TL071", "SSLCompression is on")
    return out


def detect_kind(text: str, name: str = "") -> str:
    low = name.lower()
    if "apache" in low or "httpd" in low or low.endswith(".htaccess"):
        return "apache"
    if "nginx" in low:
        return "nginx"
    if re.search(r"^\s*(<VirtualHost|SSLEngine|SSLProtocol|SSLCipherSuite)", text, re.I | re.M):
        return "apache"
    return "nginx"


def lint_config(text: str, file: str = "", kind: str | None = None, base: Path | None = None) -> tuple[list[TlsContext], list[Finding]]:
    kind = kind or detect_kind(text, file)
    contexts = (apache_contexts if kind == "apache" else nginx_contexts)(text, file)
    base = base or (Path(file).parent if file else Path("."))
    findings = [x for c in contexts for x in lint_context(c, file, base)]
    return contexts, findings
