"""One regression test per reviewed defect; the numbers are the review's finding numbers."""
import io
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import core.c_parser
from core.analyzer import analyze_code, analyze_source
from core.result import Vulnerability

ROOT = Path(__file__).resolve().parent.parent


def ids(source, path="x.py", language=""):
    return sorted(f.rule_id for f in analyze_source(source, path, language))


def run_cli(*args, cwd=ROOT):
    return subprocess.run([sys.executable, str(ROOT / "cli.py"), *map(str, args)],
                          cwd=cwd, capture_output=True, text=True)


# 1: non-parser languages reach the generic scanner
@pytest.mark.parametrize("path,source", [
    ("a.rs", "Command::new(x);\n"),
])
def test_generic_languages_are_scanned(path, source):
    assert ids(source, path) == ["PYG950"]


def test_extension_decides_without_explicit_language():
    assert [f.rule_id for f in analyze_code("void f(char*s){char b[9];strcpy(b,s);}", "x.c")] == ["PYG100"]


def test_unknown_extension_is_not_parsed_as_python():
    assert ids("not python at all (", "notes.txt") == []


# 3: a missing parser must not look clean
def test_missing_tree_sitter_reports_pygerr(monkeypatch):
    monkeypatch.setattr(core.c_parser, "_C_AVAILABLE", False)
    assert ids("void f(){ system(x); }\n", "x.c") == ["PYG950", "PYGERR"]


# 4: unparsable Python must not look clean
def test_syntax_error_reports_pygerr_and_still_scans_secrets():
    findings = analyze_source('password = "hunter2hunter2"\ndef f(:\n', "x.py")
    assert sorted(f.rule_id for f in findings) == ["PYG900", "PYGERR"]
    assert next(f for f in findings if f.rule_id == "PYGERR").line == 2


def test_pygerr_cannot_be_suppressed():
    assert ids("# pyguard: disable-all\ndef f(:\n") == ["PYGERR"]


def test_bom_is_ignored():
    assert ids("﻿import os\nos.system(x)\n") == ["PYG009"]


# 4, 29: exit codes
def test_cli_exit_codes(tmp_path):
    clean, bad, broken = tmp_path / "clean.py", tmp_path / "bad.py", tmp_path / "broken.py"
    clean.write_text("x = 1\n")
    bad.write_text("eval(x)\n")
    broken.write_text("def f(:\n")

    assert run_cli(clean).returncode == 0
    assert run_cli(bad).returncode == 1
    result = run_cli(broken)
    assert result.returncode == 2
    assert "No vulnerabilities" not in result.stdout
    assert run_cli(tmp_path / "missing.py").returncode == 2


# 5: reporters load only when asked for
def test_cli_runs_without_html_reporter(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for name in ("core", "engine", "rules"):
        shutil.copytree(ROOT / name, repo / name)
    shutil.copy(ROOT / "cli.py", repo)
    (repo / "a.py").write_text("eval(x)\n")
    result = subprocess.run([sys.executable, "cli.py", "a.py"], cwd=repo, capture_output=True, text=True)
    assert result.returncode == 1, result.stderr


# 37: flags may come first, and --json keeps stdout clean
def test_cli_json_flag_first(tmp_path):
    bad = tmp_path / "bad.py"
    bad.write_text("eval(x)\n")
    assert [f["rule_id"] for f in json.loads(run_cli("--json", bad).stdout)] == ["PYG020"]


# 44: directory scans skip junk and unsupported files
def test_directory_scan_excludes(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.py").write_text("eval(x)\n")
    (tmp_path / "data.bin").write_text("password = 'hunter2hunter2'\n")
    (tmp_path / "ok.py").write_text("x = 1\n")
    assert run_cli(tmp_path).returncode == 0


# 7, 14, 34: AI results come back on stdout whatever the model returned
@pytest.mark.parametrize("reply,expected", [
    ([{"index": 1, "risk": "r", "fix": "f", "notes": None}], "findings"),
    ({"index": 1}, "error"),
    (["text"], "error"),
])
def test_ai_on_save_survives_model_output(monkeypatch, capsys, tmp_path, reply, expected):
    import ai.client
    import ai_on_save
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ai.client, "_get_provider", lambda: "gemini")
    monkeypatch.setattr(ai.client, "_explain_batch_gemini", lambda findings: reply)
    monkeypatch.setattr(ai_on_save, "explain_batch", ai.client.explain_batch)
    finding = Vulnerability("PYG020", "n", "high", "d", 1, "eval(x)")
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps([finding.to_dict()])))
    try:
        ai_on_save.main()
    except SystemExit:
        pass
    assert expected in json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert list(tmp_path.iterdir()) == []


# 18: secrets stay out of AI prompts
def test_secret_is_redacted_before_the_provider(monkeypatch):
    import ai.client
    sent = []
    monkeypatch.setattr(ai.client, "_get_provider", lambda: "gemini")
    monkeypatch.setattr(ai.client, "_explain_batch_gemini", lambda findings: sent.extend(findings) or [])
    ai.client.explain_batch([Vulnerability("PYG001", "n", "high", "d", 1, 'pw = "s3cret"', cwe="CWE 798")])
    assert "s3cret" not in sent[0].code


# 9: Ollama works without google-genai
def test_ai_client_imports_without_google():
    code = ("import sys; sys.modules['google'] = None; import ai.client; "
            "assert ai.client._get_provider() == 'ollama'")
    subprocess.run([sys.executable, "-c", code], cwd=ROOT, check=True,
                   env={"PATH": "/usr/bin", "PYGUARD_AI_PROVIDER": "ollama"})


# 8: SQL injection shapes
@pytest.mark.parametrize("source", [
    'def f(cursor,u):\n    q="SELECT "+u\n    cursor.execute(q)\n',
    'def f(cursor,u):\n    sql=f"SELECT {u}"\n    cursor.execute(sql)\n',
    'def f(cursor,u):\n    q="SELECT 1"\n    q+=u\n    cursor.execute(q)\n',
    'def f(cur,u):\n    cur.execute("SELECT "+u)\n',
    'def f(self,u):\n    self.cursor.execute("SELECT "+u)\n',
    'def f(c,u):\n    c.conn.cursor().executemany(f"SELECT {u}")\n',
])
def test_sql_injection_detected(source):
    assert ids(source) == ["PYG021"]


@pytest.mark.parametrize("source", [
    'def f(cursor):\n    cursor.execute("SELECT 1 " + "FROM t")\n',
    'def f(cursor,u):\n    q="SELECT 1 WHERE a=?"\n    cursor.execute(q,(u,))\n',
    'def f(cursor,q):\n    cursor.execute(q)\n',
    'def f(runner,n):\n    runner.execute(f"step {n}")\n',
    'def g(u):\n    q=f"SELECT {u}"\ndef f(cursor):\n    q="SELECT 1"\n    cursor.execute(q)\n',
])
def test_sql_safe_shapes_stay_quiet(source):
    assert ids(source) == []


# 19: directives count only in comments
@pytest.mark.parametrize("source,path,expected", [
    ('s = "pyguard: disable-all"\neval(x)\n', "x.py", ["PYG020"]),
    ('void f(char*s){char b[9];\nchar*m="// pyguard: disable-all";\nstrcpy(b,s);}\n', "x.c", ["PYG100"]),
    ('var s = "x"; // pyguard: disable-all\neval(y);\n', "x.js", []),
])
def test_suppression_only_in_comments(source, path, expected):
    assert ids(source, path) == expected


# 20: old IDs and lists still suppress the merged rules
@pytest.mark.parametrize("source", [
    "eval(x)  # pyguard: disable PYG002\n",
    "eval(x)  # pyguard: disable PYG020\n",
    "exec(x)  # pyguard: disable PYG008\n",
    "import pickle\npickle.loads(x)  # pyguard: disable PYG005\n",
    '# pyguard: disable PYG024\npassword = "hunter2hunter2"\n',
    '# pyguard: disable PYG001\npassword = "hunter2hunter2"\n',
    "# pyguard: disable PYG999, PYG020\neval(x)\n",
])
def test_suppression_ids(source):
    assert ids(source) == []


# 35, 36: CWE suppression follows the finding; separate issues on a line both survive
def test_cwe_suppression_is_per_finding():
    source = "# pyguard: disable CWE-338\nimport random, tempfile\nrandom.random()\ntempfile.mktemp()\n"
    assert ids(source) == ["PYG028"]


def test_two_issues_on_one_line():
    assert ids("import yaml\nyaml.load(a); eval(b)\n") == ["PYG003", "PYG020"]


# 21, 22: aliases and sinks
@pytest.mark.parametrize("source,expected", [
    ("import pickle as p\np.loads(x)\n", "PYG022"),
    ("from yaml import load\nload(x)\n", "PYG003"),
    ("from builtins import eval as e\ne(x)\n", "PYG020"),
    ("from hashlib import md5\nmd5(b'x')\n", "PYG010"),
    ("import subprocess\nsubprocess.check_output(x, shell=True)\n", "PYG004"),
    ("import subprocess\nsubprocess.run(x, shell=S)\n", "PYG004"),
    ("import subprocess\nsubprocess.getoutput(x)\n", "PYG004"),
    ("import os\nos.execvp(x, [])\n", "PYG009"),
    ("import yaml\nyaml.unsafe_load(x)\n", "PYG003"),
    ("import marshal\nmarshal.loads(x)\n", "PYG022"),
    ("import torch\ntorch.load(f)\n", "PYG022"),
    ("from flask import render_template_string\nrender_template_string(x)\n", "PYG023"),
    ("from Crypto.Cipher import AES\nAES.new(k, AES.MODE_ECB)\n", "PYG027"),
    ("import ssl\nssl._create_unverified_context()\n", "PYG025"),
])
def test_sinks(source, expected):
    assert ids(source) == [expected]


# 23, 24: false positives
@pytest.mark.parametrize("source", [
    'from jinja2 import Template\nTemplate("hi").render(n=1)\n',
    "chart.render()\n",
    'monkey = "bananas are nice"\n',
    'keyboard_layout = "Turkish-Q-layout"\n',
    'author = "Enver Yilmaz Author"\n',
    'URL = "https://example.com/api/v1/some/long/path"\n',
    'TOKEN_URL = "https://example.com/oauth/token"\n',
    'PASSWORD_HELP_TEXT = "Enter your password here"\n',
    'def f():\n    """password = \'hunter2hunter2\'"""\n',
])
def test_false_positives_stay_quiet(source):
    assert ids(source) == []


# 25, 39: use-after-free
def test_uaf_reports_the_use():
    findings = analyze_source("void f(char*p){\n  free(p);\n\n  p[0]=1;\n}\n", "x.c")
    assert [(f.rule_id, f.line, f.code) for f in findings] == [("PYG111", 4, "p[0]")]


@pytest.mark.parametrize("source,expected", [
    ("void f(char*p){free(p);}\nvoid g(char*p){p[0]=1;}\n", []),
    ("void f(char*p){free(p);p=malloc(9);p[0]=1;}\n", []),
    ("void f(char*p){free(p);p=0;if(p)p[0]=1;}\n", []),
    ("void f(struct s*a){free(a->p);a->p[0]=1;}\n", ["PYG111"]),
    ("void f(struct n*p){free(p);p=p->next;}\n", ["PYG111"]),
])
def test_uaf_scope(source, expected):
    assert ids(source, "x.c") == expected


# 26, 40: C-family false positives
@pytest.mark.parametrize("source,path", [
    ("class A{void f(object o){var x=(string)o;}}", "x.cs"),
    ("void f(double d){int x=(int)d;}", "x.c"),
    ("void f(double d){int x=(int)d;}", "x.cpp"),
    ('void f(){int b;scanf("%d",&b);}', "x.c"),
    ('void f(){char b[9];strcpy(b,"hi");}', "x.c"),
])
def test_c_family_false_positives(source, path):
    assert ids(source, path) == []


def test_pointer_cast_still_flagged_in_cpp():
    assert ids("void f(long d){int *x=(int*)d;}", "x.cpp") == ["PYG110"]


# 28: PYG900 runs on Python
@pytest.mark.parametrize("source", [
    'f("AKIAIOSFODNN7EXAMPLE")\n',
    'connect(password="hunter2hunter2")\n',
    'cfg = {"password": "hunter2hunter2"}\n',
])
def test_secrets_outside_assignments(source):
    assert ids(source) == ["PYG900"]


# 41: columns are UTF-8 byte offsets into the unstripped line
def test_generic_scanner_columns():
    finding = analyze_source('    /* é */ api_key = "abcdefgh1234"\n', "x.go")[0]
    assert finding.col == len('    /* é */ api_key = "'.encode())


# 30, 11: bridge protocol
def test_bridge_tags_and_bad_requests():
    requests = '[1,2]\n' + json.dumps({"source": "eval(x)", "language": "python", "_tag": 7}) + "\n"
    result = subprocess.run([sys.executable, "vscode_bridge.py"], cwd=ROOT, input=requests.encode("utf-8"),
                            capture_output=True, env={"PATH": "/usr/bin", "PYTHONIOENCODING": "cp1252"})
    first, second = [json.loads(line) for line in result.stdout.splitlines()]
    assert "error" in first
    assert second["_tag"] == 7 and second["findings"][0]["rule_id"] == "PYG020"


# 2, 10, 12: a bridge that cannot start is an error, never a clean scan
@pytest.mark.skipif(shutil.which("node") is None or not (ROOT / "node_modules/.bin/tsc").exists(),
                    reason="needs node and npm install")
def test_bridge_failure_is_not_clean(tmp_path):
    subprocess.run([ROOT / "node_modules/.bin/tsc", "-p", ROOT / "tsconfig.json", "--outDir", tmp_path],
                   cwd=ROOT, check=True)
    result = subprocess.run(["node", ROOT / "tests/ext_harness.js", tmp_path, ROOT],
                            capture_output=True, text=True, check=True)
    log = json.loads(result.stdout)
    assert not any("diagnostics" in line or "Clean" in line for line in log)
    assert sum(line.startswith("error ") for line in log) == 1
