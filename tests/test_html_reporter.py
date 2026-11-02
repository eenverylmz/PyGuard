from core.result import Vulnerability
from output.html_reporter import generate_html_report


def _v(rule_id="PYG001", line=1, confidence=None):
    return Vulnerability(rule_id, "Name", "high", "Desc", line, "code", file_path="a.py", confidence=confidence)


def _render(tmp_path, findings, ai=None):
    return open(generate_html_report(findings, ai, str(tmp_path / "r.html")), encoding="utf-8").read()


def test_confidence_label_and_low_filter(tmp_path):
    report = _render(tmp_path, [_v(confidence=0.8), _v(line=2, confidence=0.3), _v(line=3)])
    assert report.count("Confidence ") == 2 and "Confidence 80%" in report and "Confidence 30%" in report
    assert report.count('data-low="1"') == 1
    assert "Hide below 50% confidence (1)" in report


def test_no_confidence_means_no_label_or_filter(tmp_path):
    report = _render(tmp_path, [_v()])
    assert "Confidence " not in report and 'id="low"' not in report


def test_ai_index_skips_pygerr(tmp_path):
    findings = [_v("PYGERR"), _v("PYG001", line=2)]
    report = _render(tmp_path, findings, [{"index": 1, "risk": "explained", "fix": "f"}])
    assert report.index("explained") > report.index("PYG001")
    assert report.count("explained") == 1


def test_no_findings_keeps_ai_banner(tmp_path):
    report = _render(tmp_path, [], [{"index": 0, "notes": "⚠️ key missing"}])
    assert "No vulnerabilities found" in report and "AI analysis unavailable: key missing" in report
