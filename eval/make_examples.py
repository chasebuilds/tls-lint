"""Regenerate examples/: public certificates from a throwaway test CA, plus sample configs.

Private keys exist only in memory while this runs and are never written.

    py -3.14 eval/make_examples.py
"""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]

import gen  # noqa: E402

OUT = HERE.parent / "examples"


def main() -> int:
    gen.NOW = dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.UTC)
    f = gen.Factory(seed=42)
    leaf = f.leaf()
    (OUT / "certs").mkdir(parents=True, exist_ok=True)
    files = {
        "certs/good-chain.pem": [leaf.der, f.inter.der],
        "certs/misordered-chain.pem": [f.inter.der, leaf.der],
        "certs/leaf-only.pem": [leaf.der],
        "certs/root-ca.pem": [f.root.der],
        "certs/bad-leaf.pem": [f.leaf(cn="203.0.113.7", sans=["www.example.com", "bad_host.example.com"], key="rsa1024",
                                      days=500, ca=True, eku=[], serial=4242).der],
    }
    files["certs/broken-bundle.pem"] = files["certs/bad-leaf.pem"] + files["certs/good-chain.pem"]
    for name, ders in files.items():
        (OUT / name).write_bytes(gen.pem(ders))
    (OUT / "nginx-good.conf").write_text(gen.nginx_conf().replace("/etc/ssl/example/fullchain.pem", "certs/good-chain.pem"))
    (OUT / "nginx-legacy.conf").write_text(gen.nginx_conf(
        protocols="TLSv1 TLSv1.1 TLSv1.2", ciphers="HIGH:RC4-SHA:DES-CBC3-SHA:AES128-SHA", hsts="max-age=600",
        stapling=False).replace("/etc/ssl/example/fullchain.pem", "certs/leaf-only.pem"))
    (OUT / "apache-legacy.conf").write_text(gen.apache_conf(protocols="all -SSLv3", ciphers="ALL:!aNULL", hsts=None,
                                                            compression=True))
    import os

    from tls_lint.cli import main as cli

    os.chdir(OUT)
    cli(["chain", "certs/broken-bundle.pem", "--now", "2026-12-01T12:00:00", "-f", "html", "-o", "report.html"])
    total = sum(p.stat().st_size for p in OUT.rglob("*") if p.is_file())
    print(f"wrote examples/ ({total} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
