"""Every sample is deliberately vulnerable, except the files listed here."""
from pathlib import Path

import pytest

from core.analyzer import analyze_source
from core.language_parser import EXT_MAP

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
CLEAN_SAMPLES = set()

FILES = sorted(p for p in SAMPLES.rglob("*") if p.suffix.lower() in EXT_MAP)


def test_all_languages_covered():
    assert {EXT_MAP[p.suffix.lower()] for p in FILES} >= {"python", "javascript", "go", "java", "php", "rust", "c", "cpp", "csharp"}


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_sample_has_findings(path):
    findings = analyze_source(path.read_text(errors="ignore"), str(path))
    rule_ids = {f.rule_id for f in findings}
    assert "PYGERR" not in rule_ids
    assert bool(rule_ids) != (path.name in CLEAN_SAMPLES)
