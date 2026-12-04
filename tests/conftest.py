import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "eval"), str(ROOT / "src")]

from gen import NOW, Factory  # noqa: E402
from tls_lint.certlints import LintContext  # noqa: E402


@pytest.fixture(scope="session")
def factory():
    return Factory(seed=11)


@pytest.fixture
def ctx():
    return LintContext(now=NOW, expiry_days=30)
