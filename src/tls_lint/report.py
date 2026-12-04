"""Text, JSON, SARIF 2.1.0 and HTML renderers."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from html import escape

from . import __version__
from . import oids as O
from .chain import ChainResult
from .config import TlsContext
from .rules import REGISTRY, Finding, severity_rank
from .x509 import Certificate

EKU_NAMES = {O.EKU_SERVER_AUTH: "serverAuth", O.EKU_CLIENT_AUTH: "clientAuth", O.EKU_ANY: "anyExtendedKeyUsage",
             "1.3.6.1.5.5.7.3.3": "codeSigning", "1.3.6.1.5.5.7.3.4": "emailProtection", "1.3.6.1.5.5.7.3.9": "OCSPSigning"}
REPO = "https://github.com/chasebuilds/tls-lint"


@dataclass
class Report:
    command: str
    targets: list[str]
    findings: list[Finding] = field(default_factory=list)
    certs: list[tuple[str, Certificate]] = field(default_factory=list)
    chain: ChainResult | None = None
    contexts: list[TlsContext] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-severity_rank(f.severity), f.file, f.lint_id))

    def counts(self) -> dict[str, int]:
        out = {"error": 0, "warning": 0, "info": 0}
        for f in self.findings:
            out[f.severity] += 1
        return out


def key_desc(c: Certificate) -> str:
    pk = c.public_key
    if pk.algorithm == "rsa":
        return f"RSA {pk.bits} (e={pk.rsa_e})"
    if pk.algorithm == "ec":
        return f"EC {pk.curve}"
    return pk.algorithm.upper() if pk.algorithm != "unknown" else pk.oid


def cert_summary(c: Certificate) -> dict:
    bc = c.basic_constraints
    return {
        "subject": str(c.subject), "issuer": str(c.issuer), "version": c.version,
        "serial": f"{c.serial:x}" if c.serial >= 0 else f"-{-c.serial:x}",
        "not_before": c.not_before.isoformat(), "not_after": c.not_after.isoformat(),
        "public_key": key_desc(c), "signature_algorithm": c.sig_name,
        "sha256": hashlib.sha256(c.der).hexdigest(),
        "san": [f"{t}:{v}" for t, v in c.san.all()] if c.san else None,
        "basic_constraints": None if bc is None else {"ca": bc[0], "path_len": bc[1]},
        "key_usage": sorted(c.key_usage) if c.key_usage is not None else None,
        "ext_key_usage": [EKU_NAMES.get(o, o) for o in c.eku] if c.eku is not None else None,
        "subject_key_id": c.ski.hex() if c.ski else None, "authority_key_id": c.aki_keyid.hex() if c.aki_keyid else None,
        "crl_distribution_points": c.crl_dps, "aia": [{"method": "OCSP" if m == O.AIA_OCSP else "caIssuers" if m == O.AIA_CA_ISSUERS else m, "uri": u} for m, u in c.aia],
        "policies": c.policies, "name_constraints": c.name_constraints, "sct_count": c.sct_count,
    }


# ---- text ---------------------------------------------------------------------------------

def to_text(r: Report) -> str:
    lines = [f"tls-lint {__version__}: {r.command} {' '.join(r.targets)}"]
    for e in r.errors:
        lines.append(f"  PARSE ERROR {e}")
    for i, (file, c) in enumerate(r.certs):
        lines.append(f"  [{i}] {c.label}  ({key_desc(c)}, {c.sig_name}, until {c.not_after:%Y-%m-%d})  {file}")
    for ctx in r.contexts:
        lines.append(f"  {ctx.kind} {ctx.label} (line {ctx.line})")
    for f in r.sorted_findings():
        loc = f"{f.file}:{f.line}" if f.line else f.file
        lines.append(f"{f.severity.upper():7} {f.lint_id} {REGISTRY[f.lint_id].name}: {f.message}  [{f.subject}] {loc}".rstrip())
    c = r.counts()
    lines.append(f"{c['error']} error(s), {c['warning']} warning(s), {c['info']} info")
    return "\n".join(lines) + "\n"


# ---- JSON ---------------------------------------------------------------------------------

def to_json(r: Report) -> str:
    used = sorted({f.lint_id for f in r.findings})
    doc = {
        "tool": "tls-lint", "version": __version__, "command": r.command, "targets": r.targets,
        "summary": r.counts(), "errors": r.errors,
        "certificates": [{"file": f, **cert_summary(c)} for f, c in r.certs],
        "chain": None if r.chain is None else {"issuers": r.chain.issuers, "signatures": r.chain.signatures},
        "findings": [f.to_dict() | {"name": REGISTRY[f.lint_id].name} for f in r.sorted_findings()],
        "lints": {i: {"name": REGISTRY[i].name, "citation": REGISTRY[i].citation, "explanation": REGISTRY[i].explanation} for i in used},
    }
    return json.dumps(doc, indent=2) + "\n"


# ---- SARIF --------------------------------------------------------------------------------

SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def to_sarif(r: Report) -> str:
    rules = [{
        "id": lint.id, "name": lint.name,
        "shortDescription": {"text": lint.name},
        "fullDescription": {"text": lint.explanation},
        "help": {"text": f"{lint.explanation} Source: {lint.citation}"},
        "defaultConfiguration": {"level": SARIF_LEVEL[lint.severity]},
        "properties": {"citation": lint.citation, "scope": lint.scope},
    } for lint in REGISTRY.values()]
    index = {lint_id: i for i, lint_id in enumerate(REGISTRY)}
    results = []
    for f in r.sorted_findings():
        loc = {"physicalLocation": {"artifactLocation": {"uri": f.file.replace("\\", "/") or "stdin"}}}
        if f.line:
            loc["physicalLocation"]["region"] = {"startLine": f.line}
        results.append({"ruleId": f.lint_id, "ruleIndex": index[f.lint_id], "level": SARIF_LEVEL[f.severity],
                        "message": {"text": f"{f.message} [{f.subject}]"}, "locations": [loc]})
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "tls-lint", "version": __version__, "informationUri": REPO, "rules": rules}},
                  "results": results}],
    }
    return json.dumps(doc, indent=2) + "\n"


# ---- HTML ---------------------------------------------------------------------------------

CSS = """
:root{--wall:#cdb9a3;--wall-2:#e9ddcf;--wood:#6b4a33;--wood-2:#8a6447;--floor:#b89a80;--glow:#fff6e6;--leaf:#6f7f52;
--ink:#2a2019;--ink-2:rgba(42,32,25,.62);--ink-3:rgba(42,32,25,.38);--glass:rgba(255,250,244,.20);--glass-edge:rgba(255,255,255,.55);
--card:rgba(255,252,248,.52);--card-hi:rgba(255,255,255,.78);--shadow:rgba(70,40,20,.22);--me:#e2583a;--good:#1f9a72;--good-bg:rgba(31,154,114,.14);
--bad:#c8452c;--bad-bg:rgba(226,88,58,.14);--warn:#a8670f;--warn-bg:rgba(200,130,20,.15);--solid:#2a2019;--solid-fg:#fbf5ee;
--f-ui:"Onest","Segoe UI",system-ui,sans-serif;--f-num:"Geist Mono",ui-monospace,"Cascadia Mono",Consolas,monospace;--r-lg:28px;--r-md:18px;--r-pill:999px}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--wall:#2a1f19;--wall-2:#3b2c22;--wood:#1d140e;--wood-2:#33241a;--floor:#241a14;--glow:#ffb867;--leaf:#2f3a24;
--ink:#f6ece2;--ink-2:rgba(246,236,226,.66);--ink-3:rgba(246,236,226,.38);--glass:rgba(34,24,18,.32);--glass-edge:rgba(255,255,255,.14);--card:rgba(48,36,28,.55);
--card-hi:rgba(70,54,42,.75);--shadow:rgba(0,0,0,.45);--me:#ff7a55;--good:#4fd1a1;--good-bg:rgba(79,209,161,.14);--bad:#ff8a6a;--bad-bg:rgba(255,122,85,.16);
--warn:#f0b45a;--warn-bg:rgba(240,180,90,.15);--solid:#f6ece2;--solid-fg:#2a2019;color-scheme:dark}}
*{box-sizing:border-box}html,body{min-height:100%;margin:0}
body{background:var(--wall);color:var(--ink);font-family:var(--f-ui);font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased}
.num,code{font-family:var(--f-num);font-variant-numeric:tabular-nums}
.room{position:fixed;inset:0;z-index:0;overflow:hidden;background:radial-gradient(60% 50% at 78% 18%,var(--glow),transparent 70%),linear-gradient(180deg,var(--wall-2) 0%,var(--wall) 62%,var(--floor) 62.2%,var(--floor) 100%)}
.room i{position:absolute;display:block}
.room .panel{left:0;top:0;width:13%;height:70%;background:repeating-linear-gradient(90deg,var(--wood) 0 18px,var(--wood-2) 18px 22px)}
.room .shelf{right:6%;top:8%;width:30%;height:46%;border-radius:6px;background:linear-gradient(180deg,var(--wood-2),var(--wood))}
.room .lock{right:13%;top:14%;width:16%;height:26%;border-radius:18px 18px 10px 10px;background:linear-gradient(160deg,var(--glow),var(--wall-2));opacity:.85}
.room .lamp{left:26%;top:18%;width:160px;height:160px;border-radius:50%;background:radial-gradient(circle,var(--glow) 0%,transparent 65%)}
.room .plant{right:2%;bottom:14%;width:120px;height:240px;border-radius:60px 60px 20px 20px;background:radial-gradient(ellipse at 50% 30%,var(--leaf),transparent 70%)}
.glass{background:var(--glass);-webkit-backdrop-filter:blur(26px) saturate(150%);backdrop-filter:blur(26px) saturate(150%);border:1px solid var(--glass-edge);box-shadow:inset 0 1px 0 var(--glass-edge),0 24px 60px -20px var(--shadow)}
.card{background:var(--card);border:1px solid var(--glass-edge);border-radius:var(--r-md);box-shadow:inset 0 1px 0 var(--glass-edge)}
.app{position:relative;z-index:1;max-width:1180px;margin:0 auto;display:flex;flex-direction:column;gap:14px;padding:18px 16px 60px}
.bar{display:flex;align-items:center;gap:12px;padding:7px 8px;border-radius:var(--r-pill)}
.who{display:flex;align-items:center;gap:10px;font-weight:600;font-size:13px;white-space:nowrap}
.who b{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;background:var(--solid);color:var(--solid-fg);font-size:11px}
.mid{flex:1;min-width:0;padding:7px 14px;border-radius:var(--r-pill);background:var(--card);font-size:13px;color:var(--ink-2);overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
.chip{font-size:12px;padding:6px 12px;border-radius:var(--r-pill);background:var(--card);white-space:nowrap;color:var(--ink-2)}
.stage{border-radius:var(--r-lg);padding:clamp(18px,3vw,30px);display:flex;flex-direction:column;gap:14px}
h1{margin:0;font-size:clamp(24px,3.4vw,32px);font-weight:600;letter-spacing:-.025em}
h2{margin:0 0 10px;font-size:15px;font-weight:600}
.sub{margin:4px 0 0;color:var(--ink-2)}
.tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.tile{padding:16px 18px;display:flex;flex-direction:column;gap:4px}.tile .lbl{font-size:12px;color:var(--ink-2)}.tile .big{font-size:30px;font-weight:500}
.tile.solid{background:var(--solid);color:var(--solid-fg);border-color:transparent}.tile.solid .lbl{color:inherit;opacity:.75}
.panel-card{padding:18px 20px;min-width:0}
.pill{display:inline-flex;font-size:11px;font-weight:600;padding:2px 8px;border-radius:var(--r-pill);white-space:nowrap}
.pill.error{background:var(--bad-bg);color:var(--bad)}.pill.warning{background:var(--warn-bg);color:var(--warn)}.pill.info{background:var(--card-hi);color:var(--ink-2)}.pill.ok{background:var(--good-bg);color:var(--good)}
table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;font-weight:500;color:var(--ink-2);font-size:12px;padding:0 10px 10px;white-space:nowrap}
td{padding:9px 10px;border-top:1px solid var(--glass-edge);vertical-align:top}tbody tr:hover td{background:var(--card)}
.scroll{overflow-x:auto}.scroll table{min-width:640px}.cite{font-size:11.5px;color:var(--ink-3)}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr));gap:14px}
dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:4px 12px;margin:0;font-size:12.5px}dt{color:var(--ink-2)}dd{margin:0;overflow-wrap:anywhere}
svg text{font-family:var(--f-ui)}.hint{font-size:11.5px;color:var(--ink-3)}
@media (max-width:860px){.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}.bar .chip{display:none}}
"""


def _worst(findings: list[Finding], subject: str) -> str | None:
    sev = [f.severity for f in findings if f.subject == subject]
    return max(sev, key=severity_rank) if sev else None


def chain_svg(r: Report) -> str:
    certs = [c for _, c in r.certs]
    if not certs:
        return ""
    n, w, h, gap = len(certs), 520, 64, 34
    total = n * h + (n - 1) * gap + 8
    color = {"error": "var(--bad)", "warning": "var(--warn)", "info": "var(--ink-3)", None: "var(--good)"}
    parts = [f'<svg viewBox="0 0 {w} {total}" width="100%" style="max-width:{w}px" role="img" aria-label="Certificate chain diagram">',
             '<defs><marker id="ah" viewBox="0 0 10 10" refX="5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
             '<path d="M0 0L10 5L0 10z" style="fill:var(--ink-2)"/></marker></defs>']
    issuers = r.chain.issuers if r.chain else [None] * n
    for i, c in enumerate(certs):
        y = 4 + i * (h + gap)
        sev = _worst(r.findings, c.label)
        role = "root" if c.self_issued and c.is_ca else "self-signed" if c.self_issued else "CA" if c.is_ca else "leaf"
        parts.append(f'<rect x="4" y="{y}" width="{w - 8}" height="{h}" rx="16" style="fill:var(--card);stroke:{color[sev]};stroke-width:2"/>')
        parts.append(f'<text x="22" y="{y + 26}" style="fill:var(--ink);font-size:15px;font-weight:600">[{i}] {escape(c.label[:46])}</text>')
        parts.append(f'<text x="22" y="{y + 47}" style="fill:var(--ink-2);font-size:12px">{role} · {escape(key_desc(c))} · {escape(c.sig_name)} · until {c.not_after:%Y-%m-%d}</text>')
        if r.chain and i + 1 < n:
            ok = issuers[i] == i + 1
            mid = y + h + gap / 2 + 4
            parts.append(f'<line x1="{w / 2}" y1="{y + h + 3}" x2="{w / 2}" y2="{y + h + gap - 4}" style="stroke:{"var(--ink-2)" if ok else "var(--bad)"};stroke-width:2{";stroke-dasharray:4 4" if not ok else ""}" marker-end="url(#ah)"/>')
            parts.append(f'<text x="{w / 2 + 12}" y="{mid}" style="fill:var(--ink-3);font-size:11px">{"issued by" if ok else "not its issuer"}</text>')
    parts.append("</svg>")
    return "".join(parts)


def _dl(d: dict) -> str:
    rows = []
    for k, v in d.items():
        if v in (None, [], {}):
            continue
        if isinstance(v, list):
            v = ", ".join(json.dumps(x) if isinstance(x, dict) else str(x) for x in v)
        elif isinstance(v, dict):
            v = json.dumps(v)
        rows.append(f"<dt>{escape(k.replace('_', ' '))}</dt><dd>{escape(str(v))}</dd>")
    return "<dl>" + "".join(rows) + "</dl>"


def to_html(r: Report) -> str:
    c = r.counts()
    rows = []
    for f in r.sorted_findings():
        lint = REGISTRY[f.lint_id]
        loc = f"{f.file}:{f.line}" if f.line else f.file
        rows.append(f'<tr><td><span class="pill {f.severity}">{f.severity}</span></td><td><code>{f.lint_id}</code><br>{escape(lint.name)}</td>'
                    f'<td>{escape(f.message)}<div class="cite">{escape(lint.explanation)} Source: {escape(lint.citation)}</div></td>'
                    f'<td>{escape(f.subject)}<div class="cite">{escape(loc)}</div></td></tr>')
    table = ('<div class="scroll"><table><thead><tr><th>Severity</th><th>Lint</th><th>Finding</th><th>Where</th></tr></thead><tbody>'
             + "".join(rows) + "</tbody></table></div>") if rows else '<p><span class="pill ok">clean</span> No findings.</p>'
    details = "".join(f'<div class="card panel-card"><h2>[{i}] {escape(cert.label)}</h2>{_dl(cert_summary(cert))}</div>' for i, (_, cert) in enumerate(r.certs))
    ctxs = "".join(f'<div class="card panel-card"><h2>{escape(x.kind)}: {escape(x.label)}</h2>{_dl({"line": x.line, "protocols": sorted(x.protocols or []), "ciphers": x.ciphers, "hsts": x.hsts, "ocsp stapling": x.stapling, "certificate": x.cert_file})}</div>' for x in r.contexts)
    errors = "".join(f'<p><span class="pill error">parse error</span> {escape(e)}</p>' for e in r.errors)
    diagram = chain_svg(r)
    title = {"chain": "Chain report", "cert": "Certificate report", "config": "Server config report"}.get(r.command, "Report")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>tls-lint {escape(title)}</title><style>{CSS}</style></head><body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="lock"></i><i class="lamp"></i><i class="plant"></i></div>
<div class="app">
<header class="bar glass"><div class="who"><b>TL</b>tls-lint</div><div class="mid">{escape(r.command)} {escape(' '.join(r.targets))}</div><span class="chip">offline · v{__version__}</span></header>
<main class="stage glass">
<div><h1>{escape(title)}</h1><p class="sub">Static lint of the files given. No network connections were made; revocation and CT logs were not checked.</p></div>
{errors}
<div class="tiles"><div class="card tile solid"><span class="lbl">Errors</span><span class="big num">{c['error']}</span></div>
<div class="card tile"><span class="lbl">Warnings</span><span class="big num">{c['warning']}</span></div>
<div class="card tile"><span class="lbl">Info</span><span class="big num">{c['info']}</span></div>
<div class="card tile"><span class="lbl">{"Certificates" if r.certs else "TLS contexts"}</span><span class="big num">{len(r.certs) or len(r.contexts)}</span></div></div>
{f'<div class="card panel-card"><h2>Chain</h2>{diagram}<p class="hint">Border color is the worst finding for that certificate. Solid arrow: the next certificate issued this one.</p></div>' if diagram else ''}
<div class="card panel-card"><h2>Findings</h2>{table}</div>
<div class="grid2">{details}{ctxs}</div>
</main></div></body></html>
"""


RENDERERS = {"text": to_text, "json": to_json, "sarif": to_sarif, "html": to_html}
