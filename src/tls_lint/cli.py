"""Command line: tls-lint cert|chain|config."""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .asn1 import ParseError
from .certlints import LintContext, lint_certificate
from .chain import analyze_chain
from .config import lint_config
from .report import RENDERERS, Report
from .rules import REGISTRY, severity_rank
from .x509 import load_certificates


def _ctx(args) -> LintContext:
    now = datetime.fromisoformat(args.now).replace(tzinfo=UTC) if args.now else datetime.now(UTC)
    return LintContext(now=now, expiry_days=args.expiry_days)


def _load(path: str, r: Report):
    try:
        return load_certificates(Path(path).read_bytes())
    except OSError as e:
        r.errors.append(f"{path}: {e.strerror or e}")
    except ParseError as e:
        r.errors.append(f"{path}: {e}")
    return []


def run(args) -> Report:
    r = Report(args.command, list(args.files))
    ctx = _ctx(args) if args.command != "config" else None
    if args.command == "cert":
        for path in args.files:
            for c in _load(path, r):
                r.certs.append((path, c))
                r.findings.extend(lint_certificate(c, ctx, path))
    elif args.command == "chain":
        path = args.files[0]
        certs = _load(path, r)
        trust = [c for t in args.trust or [] for c in _load(t, r)]
        if certs:
            r.certs = [(path, c) for c in certs]
            r.chain = analyze_chain(certs, ctx, path, trust)
            r.findings = r.chain.findings
    else:
        for path in args.files:
            try:
                text = Path(path).read_text(encoding="utf-8", errors="replace")
            except OSError as e:
                r.errors.append(f"{path}: {e.strerror or e}")
                continue
            contexts, findings = lint_config(text, path, args.type)
            r.contexts.extend(contexts)
            r.findings.extend(findings)
    if args.disable:
        off = {x.strip().upper() for x in args.disable.split(",")}
        r.findings = [f for f in r.findings if f.lint_id not in off]
    return r


def list_lints() -> str:
    rows = [f"{x.id}  {x.severity:7}  {x.scope:6}  {x.name}  ({x.citation})" for x in REGISTRY.values()]
    return "\n".join(rows) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tls-lint", description="Offline X.509 certificate and TLS server-config linter. Reads files only; never connects anywhere.")
    p.add_argument("--version", action="version", version=f"tls-lint {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp):
        sp.add_argument("-f", "--format", choices=sorted(RENDERERS), default="text")
        sp.add_argument("-o", "--output", help="write the report here instead of stdout")
        sp.add_argument("--fail-on", choices=["info", "warning", "error", "never"], default="error",
                        help="exit 1 when a finding at or above this severity exists (default: error)")
        sp.add_argument("--disable", help="comma-separated lint ids to skip")

    for name, help_ in (("cert", "lint one or more certificate files (PEM or DER)"), ("chain", "lint a PEM bundle as a chain")):
        sp = sub.add_parser(name, help=help_)
        sp.add_argument("files", nargs=1 if name == "chain" else "+")
        sp.add_argument("--expiry-days", type=int, default=30, help="warn when a certificate expires within N days (default 30)")
        sp.add_argument("--now", help="evaluate expiry at this ISO time (UTC) instead of the clock")
        if name == "chain":
            sp.add_argument("--trust", action="append", help="PEM file of trust anchors used to resolve the top issuer")
        common(sp)
    sp = sub.add_parser("config", help="lint nginx or Apache TLS configuration files")
    sp.add_argument("files", nargs="+")
    sp.add_argument("--type", choices=["nginx", "apache"], help="force the config dialect (default: detect)")
    common(sp)
    sub.add_parser("lints", help="list every lint with severity and citation")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "lints":
        sys.stdout.write(list_lints())
        return 0
    r = run(args)
    out = RENDERERS[args.format](r)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.buffer.write(out.encode("utf-8"))
    if r.errors and not r.findings and not r.certs and not r.contexts:
        return 2
    if args.fail_on != "never" and any(severity_rank(f.severity) >= severity_rank(args.fail_on) for f in r.findings):
        return 1
    return 0
