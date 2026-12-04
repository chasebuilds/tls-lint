"""Synthetic eval: per-lint precision/recall, parser agreement with cryptography, and fuzz.

    py -3.14 eval/run_eval.py [--n 5] [--fuzz 500] [--json out.json]

All numbers come from certificates and configs this script generates. They show
the lints fire on the defects they were built for and stay quiet on clean
inputs; they say nothing about real-world prevalence.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]

from crosscheck import FIELDS, compare, fuzz  # noqa: E402
from gen import NOW, Factory, cert_cases, chain_cases, config_cases  # noqa: E402
from tls_lint.certlints import LintContext, lint_certificate  # noqa: E402
from tls_lint.chain import analyze_chain  # noqa: E402
from tls_lint.config import lint_config  # noqa: E402
from tls_lint.rules import REGISTRY  # noqa: E402
from tls_lint.x509 import parse_certificate  # noqa: E402


def score(rows: list[tuple[set[str], set[str]]], scope: str) -> dict[str, dict]:
    tp, fp, fn = defaultdict(int), defaultdict(int), defaultdict(int)
    for expected, got in rows:
        for lid in got | expected:
            if REGISTRY[lid].scope != scope:
                continue
            if lid in got and lid in expected:
                tp[lid] += 1
            elif lid in got:
                fp[lid] += 1
            else:
                fn[lid] += 1
    out = {}
    for lid, lint in REGISTRY.items():
        if lint.scope != scope:
            continue
        t, p, n = tp[lid], fp[lid], fn[lid]
        out[lid] = {"name": lint.name, "tp": t, "fp": p, "fn": n,
                    "precision": t / (t + p) if t + p else None, "recall": t / (t + n) if t + n else None}
    return out


def run(n: int, n_fuzz: int) -> dict:
    ctx = LintContext(now=NOW, expiry_days=30)
    f = Factory(seed=7)
    cert_rows, chain_rows, config_rows, seeds = [], [], [], []
    agree = {k: [0, 0] for k in FIELDS}
    compared = their_fail = 0
    cases = cert_cases(f)
    for _ in range(n):
        for _name, build, expected in cases:
            der = build()
            seeds.append(der)
            got = {x.lint_id for x in lint_certificate(parse_certificate(der), ctx)}
            cert_rows.append((expected, got))
            try:
                res = compare(der)
            except ValueError:
                their_fail += 1
                continue
            compared += 1
            for k, ok in res.items():
                agree[k][0] += ok
                agree[k][1] += 1
    for _ in range(n):
        for _name, build, expected in chain_cases(f):
            certs = [parse_certificate(d) for d in build()]
            got = {x.lint_id for x in analyze_chain(certs, ctx, cert_lints=False).findings}
            chain_rows.append((expected, got))
    for name, kind, text, expected in config_cases():
        got = {x.lint_id for x in lint_config(text, f"{name}.conf", kind)[1]}
        config_rows.append((expected, got))
    fz = fuzz(seeds[: len(cases)], n_fuzz)
    total_fields = sum(v[1] for v in agree.values())
    agreed = sum(v[0] for v in agree.values())
    return {
        "cert": score(cert_rows, "cert"), "chain": score(chain_rows, "chain"), "config": score(config_rows, "config"),
        "corpus": {"cert_samples": len(cert_rows), "chain_samples": len(chain_rows), "config_samples": len(config_rows),
                   "cert_cases": len(cases), "per_case": n},
        "agreement": {"certs_compared": compared, "cryptography_refused": their_fail, "fields": len(FIELDS),
                      "field_checks": total_fields, "agreed": agreed,
                      "disagreements": {k: v[1] - v[0] for k, v in agree.items() if v[0] != v[1]}},
        "fuzz": fz,
    }


def _fmt(x):
    return "n/a" if x is None else f"{x:.2f}"


def markdown(res: dict) -> str:
    lines = ["| Lint | Name | TP | FP | FN | Precision | Recall |", "|---|---|---|---|---|---|---|"]
    for scope in ("cert", "chain", "config"):
        for lid, s in res[scope].items():
            lines.append(f"| {lid} | {s['name']} | {s['tp']} | {s['fp']} | {s['fn']} | {_fmt(s['precision'])} | {_fmt(s['recall'])} |")
    a, fz, c = res["agreement"], res["fuzz"], res["corpus"]
    lines += ["", f"Corpus: {c['cert_samples']} certs ({c['cert_cases']} cases x {c['per_case']}), "
                  f"{c['chain_samples']} bundles, {c['config_samples']} configs.",
              f"Parser agreement: {a['agreed']}/{a['field_checks']} field checks over {a['certs_compared']} certs "
              f"({a['fields']} fields each; cryptography refused {a['cryptography_refused']}). Disagreements: {a['disagreements'] or 'none'}.",
              f"Fuzz: {fz['mutations']} mutations, {fz['parsed']} parsed, {fz['typed_error']} typed ParseError, 0 crashes."]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=5, help="samples per defect case")
    ap.add_argument("--fuzz", type=int, default=500)
    ap.add_argument("--json", help="also write raw results here")
    args = ap.parse_args()
    res = run(args.n, args.fuzz)
    if args.json:
        Path(args.json).write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
    print(markdown(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
