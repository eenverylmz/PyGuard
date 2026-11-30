"""CLI flags, .pyguard.toml, SARIF, --deps (HTTP mocked), --html states."""
import json
import sys
from pathlib import Path

import pytest
import requests

import cli
from core import deps
import core.config
from core.config import apply_config, find_config, load_config
from core.result import Vulnerability

EVAL = "eval(x)\n"  # PYG020


def finding(rule_id="PYG001", severity="high", confidence=0.9):
    return Vulnerability(rule_id, "n", severity, "d", 1, "c", file_path="a.py", confidence=confidence)


def run(monkeypatch, capsys, *args):
    monkeypatch.setattr(sys, "argv", ["pyguard", *map(str, args)])
    with pytest.raises(SystemExit) as e:
        cli.main()
    out, err = capsys.readouterr()
    return e.value.code, out, err


def rule_ids(out):
    return [f["rule_id"] for f in json.loads(out)]


@pytest.fixture
def project(tmp_path):
    (tmp_path / "bad.py").write_text(EVAL)
    return tmp_path


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self.payload


# config
def test_load_config_walks_up_from_file(tmp_path):
    (tmp_path / ".pyguard.toml").write_text('disable = ["PYG001"]\nmin_confidence = 0.5\n')
    nested = tmp_path / "a" / "b"
    nested.mkdir(parents=True)
    (nested / "x.py").write_text("")
    assert load_config(str(nested / "x.py")) == {"disable": ["PYG001"], "min_confidence": 0.5}


def test_load_config_none_found(tmp_path):
    assert load_config(str(tmp_path)) == {}


@pytest.mark.parametrize("text", [
    "disable = [", 'disable = "PYG001"', 'severity = "severe"', "min_confidence = 2", "min_confidence = true",
    'disabled = ["PYG001"]',
])
def test_bad_config_raises_with_path(tmp_path, text):
    path = tmp_path / ".pyguard.toml"
    path.write_text(text)
    with pytest.raises(ValueError, match=".pyguard.toml"):
        load_config(str(tmp_path))


def test_apply_config_filters_and_keeps_pygerr():
    findings = [finding("A"), finding("B", severity="low"), finding("C", confidence=0.1), finding("D", confidence=None),
                finding("PYGERR", severity="medium", confidence=None)]
    assert [v.rule_id for v in apply_config(findings, {"disable": ["A", "PYGERR"], "severity": "high",
                                                       "min_confidence": 0.5})] == ["PYGERR"]
    assert apply_config(findings, {}) == findings


def test_config_walk_stops_at_repo_root(tmp_path):
    (tmp_path / ".pyguard.toml").write_text('disable = ["PYG001"]\n')
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "src").mkdir()
    assert load_config(str(repo / "src")) == {} and find_config(str(repo)) is None
    (repo / ".pyguard.toml").write_text('severity = "high"\n')
    assert load_config(str(repo / "src")) == {"severity": "high"}


def test_worktree_git_file_is_a_repo_root(tmp_path):
    (tmp_path / ".pyguard.toml").write_text('severity = "high"\n')
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").write_text("gitdir: elsewhere\n")
    assert find_config(str(repo)) is None


def test_python_without_tomllib(tmp_path, monkeypatch):
    monkeypatch.setattr(core.config, "tomllib", None)
    assert load_config(str(tmp_path)) == {}  # no config file: the scan goes on
    (tmp_path / ".pyguard.toml").write_text("")
    with pytest.raises(ValueError, match="3.11"):
        load_config(str(tmp_path))


def test_apply_config_reports_hidden_count():
    findings = [finding("A"), finding("B"), finding("PYGERR")]
    kept = apply_config(findings, {"disable": ["A"]})
    assert isinstance(kept, list) and [v.rule_id for v in kept] == ["B", "PYGERR"] and kept.hidden == 1
    assert apply_config(findings, {}).hidden == 0


@pytest.mark.parametrize("rule", ["PYG002", "pyg020", "cwe-95", "CWE 95"])
def test_disable_takes_what_inline_directives_take(rule):
    v = finding("PYG020")
    v.cwe = "CWE-95"
    assert apply_config([v], {"disable": [rule]}) == []


def test_disable_bare_cwe_hides_nothing():
    assert len(apply_config([finding()], {"disable": ["CWE"]})) == 1


def test_config_use_is_always_announced(project, monkeypatch, capsys):
    config = project / ".pyguard.toml"
    config.write_text('disable = ["PYG020"]\n')
    (project / "skip.py").write_text(EVAL)
    code, out, err = run(monkeypatch, capsys, project, "--json", "--exclude", "skip.py")
    assert (code, rule_ids(out)) == (0, [])
    assert f"[CONFIG] Using {config}: 1 finding(s) hidden, 1 file(s) excluded" in err
    config.write_text("")
    assert f"Using {config}: 0 finding(s) hidden, 0 file(s)" in run(monkeypatch, capsys, project)[2]


def test_no_config_flag_ignores_file_even_if_broken(project, monkeypatch, capsys):
    (project / ".pyguard.toml").write_text("disable = [")
    code, _, err = run(monkeypatch, capsys, project, "--no-config")
    assert code == 1 and "[CONFIG]" not in err


def test_bad_config_is_tool_error(project, monkeypatch, capsys):
    (project / ".pyguard.toml").write_text("disable = [")
    code, out, err = run(monkeypatch, capsys, project)
    assert code == 2 and ".pyguard.toml" in err


# flags
def test_severity_flag_overrides_config(project, monkeypatch, capsys):
    (project / "bad.py").write_text("import os\nos.popen(x)\n")  # high
    assert run(monkeypatch, capsys, project, "--severity", "CRITICAL")[0] == 0
    (project / ".pyguard.toml").write_text('severity = "critical"\n')
    assert run(monkeypatch, capsys, project)[0] == 0
    code, out, _ = run(monkeypatch, capsys, project, "--json", "--severity", "high")
    assert (code, rule_ids(out)) == (1, ["PYG026"])


def test_invalid_flag_values_are_tool_errors(project, monkeypatch, capsys):
    assert run(monkeypatch, capsys, project, "--severity", "nope")[0] == 2
    assert run(monkeypatch, capsys, project, "--min-confidence", "5")[0] == 2
    assert run(monkeypatch, capsys, project, "--min-confidence", "abc")[0] == 2
    assert run(monkeypatch, capsys, project, "--no-such-flag")[0] == 2


def test_min_confidence_flag(project, monkeypatch, capsys):
    monkeypatch.setattr(cli, "analyze_code", lambda code, file_path: [finding(confidence=0.4)])
    assert run(monkeypatch, capsys, project, "--min-confidence", "0.5")[0] == 0
    assert run(monkeypatch, capsys, project, "--min-confidence", "0.4")[0] == 1


def test_exclude_merges_flag_and_config(project, monkeypatch, capsys):
    (project / ".pyguard.toml").write_text('exclude = ["vendor"]\n')
    for name in ("vendor/a.py", "gen/deep/b.py", "src/c.min.js", "src/keep.py"):
        (project / name).parent.mkdir(parents=True, exist_ok=True)
        (project / name).write_text(EVAL)
    code, out, _ = run(monkeypatch, capsys, project, "--json", "--exclude", "gen, **/*.min.js,bad.py")
    assert [Path(f["file_path"]).name for f in json.loads(out)] == ["keep.py"]


def test_exclude_never_drops_explicit_file(project, monkeypatch, capsys):
    assert run(monkeypatch, capsys, project / "bad.py", "--exclude", "bad.py")[0] == 1


def test_exclude_everything_is_tool_error(project, monkeypatch, capsys):
    assert run(monkeypatch, capsys, project, "--exclude", "*")[0] == 2


# SARIF
def test_sarif_shape_and_levels(project, monkeypatch, capsys):
    (project / "broken.py").write_text("def f(:\n")
    (project / "cöde dir").mkdir()
    (project / "cöde dir" / "x.py").write_text(EVAL)
    out_path = project / "r.sarif"
    code, _, _ = run(monkeypatch, capsys, project, "--sarif", out_path)
    assert code == 2

    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["version"] == "2.1.0" and "$schema" in report
    sarif_run = report["runs"][0]
    assert sarif_run["invocations"] == [{"executionSuccessful": False}]
    rules = sarif_run["tool"]["driver"]["rules"]
    assert len({r["id"] for r in rules}) == len(rules)
    levels = {}
    for result in sarif_run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in ("error", "warning", "note") and result["message"]["text"]
        location = result["locations"][0]["physicalLocation"]
        assert location["region"]["startLine"] >= 1
        assert location["artifactLocation"]["uri"].startswith("file://") and " " not in location["artifactLocation"]["uri"]
        levels[result["ruleId"]] = result["level"]
    assert levels["PYGERR"] == "error" and "PYG020" in levels


def test_sarif_clean_scan(tmp_path, monkeypatch, capsys):
    (tmp_path / "ok.py").write_text("x = 1\n")
    out_path = tmp_path / "r.sarif"
    assert run(monkeypatch, capsys, tmp_path, "--sarif", out_path)[0] == 0
    sarif_run = json.loads(out_path.read_text())["runs"][0]
    assert sarif_run["results"] == [] and sarif_run["invocations"] == [{"executionSuccessful": True}]


def test_sarif_relative_path_and_severity_levels():
    from core.sarif import _uri, LEVELS
    assert _uri("./a b/c.py") == "a%20b/c.py"
    assert LEVELS == {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


# --deps
REQUIREMENTS = """\
# comment
Django[argon2]==3.2.0 ; python_version > "3.8"  # inline
requests>=2.0
flask
pkg-with.dots==1.0 \\
    --hash=sha256:abc
wild==1.*
-r other.txt
"""


def test_parse_requirements_counts_unpinned(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text(REQUIREMENTS)
    pins, skipped = deps.parse_requirements(str(path))
    assert [(p[0], p[1], p[2]) for p in pins] == [("Django", "3.2.0", 2), ("pkg-with.dots", "1.0", 5)]
    assert skipped == 4


def test_deps_reports_vulns_and_follows_pages(project, monkeypatch, capsys):
    (project / "requirements.txt").write_text("django==3.2.0\nsafe==1.0\nflask\n")
    calls = []

    def post(url, json, timeout):
        calls.append(json["queries"])
        if len(calls) == 1:
            return FakeResponse({"results": [{"vulns": [{"id": "GHSA-1"}], "next_page_token": "t"}, {}]})
        return FakeResponse({"results": [{"vulns": [{"id": "GHSA-2"}]}]})

    monkeypatch.setattr(deps.requests, "post", post)
    code, out, err = run(monkeypatch, capsys, project, "--deps", "--json", "--exclude", "*.py")
    # bad.py is excluded and nothing else is scannable, so the empty scan stays exit 2 whatever deps find
    assert code == 2
    assert calls[0][0] == {"package": {"name": "django", "ecosystem": "PyPI"}, "version": "3.2.0"}
    assert calls[1] == [{**calls[0][0], "page_token": "t"}]
    found = json.loads(out)
    assert [f["rule_id"] for f in found] == ["PYG400", "PYG400"]
    assert "GHSA-2" in found[1]["name"] and found[1]["line"] == 1
    assert "2 pinned" in err and "1 unpinned" in err


def test_deps_vuln_exits_1(tmp_path, monkeypatch, capsys):
    (tmp_path / "ok.py").write_text("x = 1\n")
    (tmp_path / "requirements.txt").write_text("django==3.2.0\n")
    monkeypatch.setattr(deps.requests, "post",
                        lambda *a, **k: FakeResponse({"results": [{"vulns": [{"id": "GHSA-1"}]}]}))
    assert run(monkeypatch, capsys, tmp_path, "--deps")[0] == 1


@pytest.mark.parametrize("post", [
    lambda *a, **k: (_ for _ in ()).throw(requests.ConnectionError("down")),
    lambda *a, **k: FakeResponse({"unexpected": 1}),
    lambda *a, **k: FakeResponse({"results": []}),
])
def test_deps_failure_is_tool_error_not_clean(tmp_path, monkeypatch, capsys, post):
    (tmp_path / "ok.py").write_text("x = 1\n")
    (tmp_path / "requirements.txt").write_text("django==3.2.0\n")
    monkeypatch.setattr(deps.requests, "post", post)
    code, out, err = run(monkeypatch, capsys, tmp_path, "--deps")
    assert code == 2 and "No vulnerabilities" not in out and "[DEPS]" in err


def test_deps_only_unpinned_is_not_clean(tmp_path, monkeypatch, capsys):
    (tmp_path / "ok.py").write_text("x = 1\n")
    (tmp_path / "requirements.txt").write_text("flask\nrequests>=2\n")
    monkeypatch.setattr(deps.requests, "post", lambda *a, **k: pytest.fail("nothing to query"))
    code, out, err = run(monkeypatch, capsys, tmp_path, "--deps")
    assert code == 2 and "No vulnerabilities" not in out and "nothing was checked" in err


def test_deps_missing_requirements_is_tool_error(project, monkeypatch, capsys):
    assert run(monkeypatch, capsys, project, "--deps")[0] == 2


def test_no_network_without_flag(project, monkeypatch, capsys):
    (project / "requirements.txt").write_text("django==3.2.0\n")

    def boom(*a, **k):
        raise AssertionError("network used without --deps")

    monkeypatch.setattr(deps.requests, "post", boom)
    assert run(monkeypatch, capsys, project)[0] == 1


# --html
def test_html_no_findings_state(tmp_path, monkeypatch, capsys):
    (tmp_path / "ok.py").write_text("x = 1\n")
    monkeypatch.chdir(tmp_path)
    assert run(monkeypatch, capsys, "ok.py", "--html")[0] == 0
    assert "No vulnerabilities found" in (tmp_path / "html/pyguard_report.html").read_text(encoding="utf-8")


def test_html_ai_failure_banner(project, monkeypatch, capsys):
    import ai.background_ai
    import ai.client
    monkeypatch.setattr(ai.client, "explain_batch", lambda f: [{"index": 0, "error": True, "notes": "provider down"}])
    monkeypatch.setattr(ai.background_ai, "generate_ai_reports",
                        lambda *a: pytest.fail("AI report written for a failed batch"))
    monkeypatch.chdir(project)
    assert run(monkeypatch, capsys, "bad.py", "--html", "--ai")[0] == 1
    assert "AI analysis unavailable: provider down" in (project / "html/pyguard_report.html").read_text(encoding="utf-8")


def test_html_skipped_when_scan_failed_with_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert run(monkeypatch, capsys, ".", "--html")[0] == 2
    assert not (tmp_path / "html").exists()


# Secret redaction in local output
SECRET = "sk_live_" + "abcdef1234567890XYZ"  # split so secret scanners skip this file


def test_output_redacts_secrets_keeps_other_literals(tmp_path, monkeypatch, capsys):
    (tmp_path / "s.py").write_text(f'API_KEY = "{SECRET}"\neval("harmless_word")\n')
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(monkeypatch, capsys, "s.py", "--json", "--html")
    assert code == 1
    html = (tmp_path / "html/pyguard_report.html").read_text(encoding="utf-8")
    for text in (out, html):
        assert SECRET not in text
        assert "harmless_word" in text
    assert "<redacted secret>" in out
    assert "&lt;redacted secret&gt;" in html or "<redacted secret>" in html
    _, out, _ = run(monkeypatch, capsys, "s.py")
    assert SECRET not in out and "<redacted secret>" in out


def test_redact_findings_without_literal_masking():
    from core.redact import redact_findings
    v = Vulnerability("PYG020", "n", "high", "d", 1, 'eval("harmless_word")', file_path="a.py")
    assert redact_findings([v], mask_literals=False)[0].code == 'eval("harmless_word")'
    assert "harmless_word" not in redact_findings([v])[0].code


@pytest.mark.parametrize("raw,shown", [("CWE 89", "CWE-89"), ("CWE-79", "CWE-79"), ("22", "CWE-22"), (None, None), ("", "")])
def test_cwe_has_one_form(raw, shown):
    from core.result import Vulnerability
    assert Vulnerability("R", "n", "high", "d", 1, "", cwe=raw).cwe == shown


@pytest.mark.parametrize("code,masked", [
    ('query = "SELECT name FROM users WHERE id = " + uid', False),  # a fix needs the query text
    ('path = "config.txt"', False),
    ('password = "hunter22"', True),
    ('API_KEY = "sk_live_' + 'abcdef1234567890XYZ"', True),
])
def test_report_and_fix_masking_keeps_non_secret_assignments(code, masked):
    from core.redact import REDACTED, _mask_secrets
    assert (REDACTED in _mask_secrets(code, mask_literals=False)) is masked
    assert REDACTED in _mask_secrets(code)  # AI explanations still mask every assigned value


def test_terminal_output_drops_escape_sequences(capsys):
    import cli
    from core.result import Vulnerability
    cli.print_findings([Vulnerability("R", "n", "high", "d", 1, "\x1b[2Jeval(x)\x9b‮\n\tok", file_path="a\x1b]0;b.py")], True)
    out = capsys.readouterr().out
    assert not set("\x1b\x9b‮") & set(out) and "eval(x)\n\tok" in out
