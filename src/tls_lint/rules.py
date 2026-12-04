"""Lint registry and finding model shared by certificate, chain and config lints."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass

SEVERITIES = ("info", "warning", "error")


@dataclass(frozen=True, slots=True)
class Lint:
    id: str
    name: str
    severity: str
    scope: str
    citation: str
    explanation: str


@dataclass(slots=True)
class Finding:
    lint_id: str
    severity: str
    message: str
    file: str = ""
    line: int | None = None
    subject: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


REGISTRY: dict[str, Lint] = {}
CHECKS: dict[str, Callable] = {}


def register(id: str, name: str, severity: str, scope: str, citation: str, explanation: str):
    if id in REGISTRY:
        raise ValueError(f"duplicate lint id {id}")
    REGISTRY[id] = Lint(id, name, severity, scope, citation, explanation)

    def deco(fn: Callable) -> Callable:
        CHECKS[id] = fn
        return fn

    return deco


def declare(id: str, name: str, severity: str, scope: str, citation: str, explanation: str) -> None:
    """Register a lint whose logic lives in a multi-lint analyzer (chain, config)."""
    register(id, name, severity, scope, citation, explanation)


def make(lint_id: str, message: str, **kw) -> Finding:
    return Finding(lint_id, REGISTRY[lint_id].severity, message, **kw)


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


BR = "CA/B Forum TLS Baseline Requirements v2.x"
MOZ = "Mozilla Server Side TLS guidelines v5.7 (wiki.mozilla.org/Security/Server_Side_TLS)"
