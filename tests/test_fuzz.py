from crosscheck import fuzz
from gen import Factory, cert_cases

FUZZ_N = 400


def test_seeded_fuzz_only_typed_errors():
    f = Factory(seed=5)
    seeds = [build() for _, build, _ in cert_cases(f)[:12]]
    stats = fuzz(seeds, FUZZ_N, seed=2026)
    assert stats["parsed"] + stats["typed_error"] == FUZZ_N
    assert stats["typed_error"] > 0 and stats["parsed"] > 0
