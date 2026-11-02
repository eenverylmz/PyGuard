"""Each rule fires on tests/rule_cases/<rule>_vulnerable.* and stays quiet on <rule>_safe.*."""
import importlib
import time
from pathlib import Path

import pytest

from core import taint
from core.analyzer import analyze_source
from rules import load_rule_checks

CASES = Path(__file__).resolve().parent / "rule_cases"
SAFE = sorted(CASES.glob("*_safe.*"))
VULNERABLE = sorted(CASES.glob("*_vulnerable.*"))
# rules/web_framework.py reports several rule IDs, so its cases are named per ID
WEB_RULES = {"web_debug": "PYG040", "web_csrf": "PYG041", "web_mark_safe": "PYG042", "web_allowed_hosts": "PYG043"}


def case_rule(path, suffix):
    rule = path.stem.removesuffix(suffix)
    return WEB_RULES.get(rule) or importlib.import_module(f"rules.{rule}").RULE_ID


def findings(path):
    return analyze_source(path.read_text(), str(path))


def scan(source, path="x.py"):
    return analyze_source(source, path)


def test_every_rule_has_a_pair():
    # other languages' rules are covered by tests/test_languages.py
    modules = {c.__module__.removeprefix("rules.") for c in load_rule_checks()
               if not c.__module__.startswith(("rules.js_", "rules.ts_", "rules.java_", "rules.go_"))}
    stems = {p.stem.removesuffix("_safe") for p in SAFE}
    assert stems == {p.stem.removesuffix("_vulnerable") for p in VULNERABLE}
    assert modules - {"web_framework"} <= stems


@pytest.mark.parametrize("path", VULNERABLE, ids=lambda p: p.stem)
def test_vulnerable_case_fires(path):
    assert case_rule(path, "_vulnerable") in {f.rule_id for f in findings(path)}


@pytest.mark.parametrize("path", SAFE, ids=lambda p: p.stem)
def test_safe_case_is_quiet(path):
    assert case_rule(path, "_safe") not in {f.rule_id for f in findings(path)}


@pytest.mark.parametrize("path", VULNERABLE + SAFE, ids=lambda p: p.stem)
def test_every_finding_has_a_confidence(path):
    for f in findings(path):
        assert isinstance(f.confidence, float) and 0.0 <= f.confidence <= 1.0, f.rule_id


def confidence(source, rule_id, path="x.py"):
    return next((f.confidence for f in scan(source, path) if f.rule_id == rule_id), None)


# Taint: one case per way input travels, always ending in eval()
@pytest.mark.parametrize("body", [
    "x = input()\neval(x)",
    "x = request.args.get('q')\neval(x)",
    "x = request.form['q']\neval(x)",
    "x = request.json['q']\neval(x)",
    "x = request.values['q']\neval(x)",
    "x = request.data\neval(x)",
    "x = request.get_json()['q']\neval(x)",
    "x = sys.argv[1]\neval(x)",
    "a = input()\nb = a\neval(b)",
    "a = input()\neval('1+' + a)",
    "a = input()\neval(f'1+{a}')",
    "a = input()\neval('1+{}'.format(a))",
    "a = input()\neval('1+%s' % a)",
    "a = input()\neval(' '.join([a]))",
    "a = input().strip()\neval(a.lower())",
    "x = '1'\nx += input()\neval(x)",
    "x = '1'\nif c:\n    x = input()\neval(x)",
    "x = input() if c else '1'\neval(x)",
    "parts = []\nparts.append(input())\neval(' '.join(parts))",
    "d = {}\nd['k'] = input()\neval(d['k'])",
    "for a in sys.argv:\n    eval(a)",
    "a, b = input(), '1'\neval(a)",
    "try:\n    x = input()\nexcept E:\n    x = '1'\neval(x)",
    "x = '1'\nf = lambda y: eval(y + input())",
    "x = input()\nx = '1'\neval(x)",  # bindings join in any order, so a later constant cannot clear it
    "x = input()\nif c:\n    x = '1'\n    eval(x)",
    "eval(clean(input()))",  # an unknown call keeps its argument's taint
])
def test_taint_reaches_sink(body):
    indented = "\n".join("    " + line for line in body.splitlines())
    source = f"import sys\nfrom flask import request\ndef f(c):\n{indented}\n"
    assert confidence(source, "PYG020") == taint.TAINTED


@pytest.mark.parametrize("body", [
    "eval('1+1')",
    "x = '1'\ny = x + '+1'\neval(f'{y}')",
    "a, b = input(), '1'\neval(b)",
    "n = int(input())\neval(f'1+{n}')",
    "eval(LIMIT)",
])
def test_constant_is_low(body):
    indented = "\n".join("    " + line for line in body.splitlines())
    assert confidence(f"LIMIT = '9'\ndef f(c):\n{indented}\n", "PYG020") == taint.CONSTANT


@pytest.mark.parametrize("body", [
    "eval(c)",
    "eval(os.environ['X'])",
    "eval(os.environ.get('X'))",
    "eval(os.getenv('X'))",
    "eval(c + '1')",
    "LIMIT = c\neval(LIMIT)",
])
def test_unknown_stays_medium(body):
    indented = "\n".join("    " + line for line in body.splitlines())
    assert confidence(f"import os\nLIMIT = '9'\ndef f(c):\n{indented}\n", "PYG020") == taint.UNKNOWN


def test_parameter_shadows_a_module_constant():
    assert confidence("x = '1'\ndef f(x):\n    eval(x)\n", "PYG020") == taint.UNKNOWN


def test_no_taint_across_functions():
    source = "def g():\n    x = input()\ndef f(x):\n    eval(x)\n"
    assert confidence(source, "PYG020") == taint.UNKNOWN


def test_nested_function_sees_outer_variable():
    assert confidence("def f():\n    x = input()\n    def g():\n        eval(x)\n", "PYG020") == taint.TAINTED


def test_module_level_flow():
    assert confidence("x = input()\neval(x)\n", "PYG020") == taint.TAINTED


def test_aliased_sources():
    assert confidence("from flask import request as r\neval(r.args['q'])\n", "PYG020") == taint.TAINTED
    assert confidence("from sys import argv\neval(argv[1])\n", "PYG020") == taint.TAINTED
    assert confidence("import flask\neval(flask.request.form['q'])\n", "PYG020") == taint.TAINTED


# Every sink uses taint: tainted is high, a plain variable medium, a constant low or silent
TAINTED_ARG, UNKNOWN_ARG = "input()", "url_path"


@pytest.mark.parametrize("rule_id,template,constant", [
    ("PYG020", "eval({})", taint.CONSTANT),
    ("PYG009", "import os\nos.system({})", taint.CONSTANT),
    ("PYG026", "import os\nos.popen({})", taint.CONSTANT),
    ("PYG004", "import subprocess\nsubprocess.run({}, shell=True)", taint.CONSTANT),
    ("PYG022", "import pickle\npickle.loads({})", taint.CONSTANT),
    ("PYG003", "import yaml\nyaml.load({})", taint.CONSTANT),
    ("PYG013", "open({})", None),
    ("PYG014", "import requests\nrequests.get({})", None),
    ("PYG023", "from jinja2 import Template\nTemplate({})", None),
    ("PYG021", "cursor.execute('SELECT ' + {})", None),
])
def test_sink_confidence(rule_id, template, constant):
    assert confidence(template.format(TAINTED_ARG), rule_id) == taint.TAINTED
    assert confidence(template.format(UNKNOWN_ARG), rule_id) == taint.UNKNOWN
    assert confidence(template.format("'x'"), rule_id) == constant


def test_user_input_reaches_sql_without_sql_text():
    assert confidence("q = input()\ncursor.execute(q)\n", "PYG021") == taint.TAINTED
    assert confidence("q = input()\nrunner.execute(q)\n", "PYG021") is None


def test_input_with_innocent_name_reaches_path_and_url():
    assert confidence("from flask import request\nz = request.args['a']\nopen(z)\n", "PYG013") == taint.TAINTED
    source = "import requests\nfrom flask import request\nz = request.args['a']\nrequests.get(z)\n"
    assert confidence(source, "PYG014") == taint.TAINTED


def test_path_join_taints_from_any_argument():
    source = "import os\nBASE = '/srv'\nname = input()\nos.path.join(BASE, name)\n"
    assert confidence(source, "PYG013") == taint.TAINTED


def test_constant_variable_does_not_reach_path_or_url():
    assert confidence("filename = '/etc/app.conf'\nopen(filename)\n", "PYG013") is None
    assert confidence("import requests\nurl = 'https://example.com'\nrequests.get(url)\n", "PYG014") is None


H = "import requests\nfrom flask import request, render_template_string\n"
T = "request.args['x']"


# Rex's repros: every shape here used to read CONSTANT or crash taint, and lost the finding
@pytest.mark.parametrize("rule_id,body", [
    # 1: no-argument method call before the sink
    ("PYG021", f"def f(conn, cur):\n    conn.commit()\n    cur.execute('SELECT ' + {T})\n"),
    ("PYG013", f"def f():\n    parts = []\n    parts.clear()\n    open({T})\n"),
    ("PYG014", "def f(s):\n    s.flush()\n    u = request.args['u']\n    requests.get(u)\n"),
    ("PYG020", f"def f(app):\n    app.setup()\n    eval({T})\n"),
    ("PYG021", f"def f(cur):\n    d = {{'q': 'SELECT 1'}}\n    d.update(q={T})\n    cur.execute(d['q'])\n"),
    # 3: other scopes
    ("PYG021", f"q = 'SELECT 1'\ndef s():\n    global q\n    q = {T}\ndef go(cur):\n    cur.execute(q)\n"),
    ("PYG014", f"u = 'x'\ndef s():\n    global u\n    u = {T}\ndef go():\n    requests.get(u)\n"),
    ("PYG013", f"p = 'x'\ndef s():\n    global p\n    p = {T}\ndef go():\n    open(p)\n"),
    ("PYG023", f"t = 'x'\ndef s():\n    global t\n    t = {T}\ndef go():\n    render_template_string(t)\n"),
    ("PYG014", f"def o():\n    u = 'x'\n    def i():\n        nonlocal u\n        u = {T}\n    i()\n    requests.get(u)\n"),
    ("PYG014", f"def o():\n    u = 'x'\n    def i():\n        requests.get(u)\n    u = {T}\n"),
    ("PYG014", f"def o():\n    u = 'x'\n    f = lambda: requests.get(u)\n    u = {T}\n"),
    # 4: walrus
    ("PYG014", f"def f():\n    u = 'x'\n    if (u := {T}):\n        requests.get(u)\n"),
    ("PYG014", f"def f():\n    u = 'x'\n    print(u := {T})\n    requests.get(u)\n"),
    ("PYG021", f"def f(cur):\n    q = '1'\n    while (q := {T}):\n        cur.execute(q)\n"),
    ("PYG021", f"def f(cur):\n    q = '1'\n    z = [(q := {T})]\n    cur.execute(q)\n"),
    # 5: loop back-edges
    ("PYG021", f"def f(cur, r):\n    q = '1'\n    for i in r:\n        cur.execute(q)\n        q = {T}\n"),
    ("PYG014", f"def f():\n    u = 'x'\n    while True:\n        requests.get(u)\n        u = {T}\n"),
    ("PYG014", f"def f(a):\n    u = 'x'\n    for i in a:\n        if i:\n            u = {T}\n        else:\n            requests.get(u)\n"),
    # 6: try
    ("PYG014", f"def f():\n    u = 'x'\n    try:\n        u = {T}\n    except E:\n        pass\n    else:\n        requests.get(u)\n"),
    ("PYG014", f"def f():\n    u = 'x'\n    try:\n        u = {T}\n    finally:\n        requests.get(u)\n"),
    ("PYG014", f"def f():\n    u = 'x'\n    try:\n        u = {T}\n    except ValueError:\n        requests.get(u)\n"),
    # 7: mutation through a helper, an alias, a nested key or a wrapped call
    ("PYG021", "def f(cur):\n    d = {'q': 'SELECT 1'}\n    fill(d)\n    cur.execute(d['q'])\n"),
    ("PYG021", "def f(cur):\n    l = ['SELECT 1']\n    fill(l)\n    cur.execute(l[0])\n"),
    ("PYG014", f"def f():\n    a = ['x']\n    b = a\n    b.append({T})\n    requests.get(a[-1])\n"),
    ("PYG014", f"def f():\n    a = {{'u': 'x'}}\n    b = a\n    b['u'] = {T}\n    requests.get(a['u'])\n"),
    ("PYG014", f"def f():\n    d = {{'a': {{'u': 'x'}}}}\n    d['a']['u'] = {T}\n    requests.get(d['a']['u'])\n"),
    ("PYG014", f"def f():\n    l = ['x']\n    r = l.append({T})\n    requests.get(l[0])\n"),
    ("PYG014", f"async def f():\n    l = ['x']\n    await l.put({T})\n    requests.get(l[0])\n"),
    # 8: comprehension and match variables
    ("PYG014", "def f():\n    x = 'a'\n    return [requests.get(x) for x in request.args.getlist('u')]\n"),
    ("PYG013", "def f():\n    p = 'a'\n    return [open(p) for p in request.args.getlist('u')]\n"),
    ("PYG014", "def f():\n    u = 'x'\n    match request.args:\n        case {'u': u}:\n            requests.get(u)\n"),
    # 17: more request attributes, and an unknown call keeps taint
    ("PYG014", "u = request.headers['x']\nrequests.get(u)\n"),
    ("PYG021", "def f(cur):\n    q = request.cookies['x']\n    cur.execute(q)\n"),
    ("PYG014", f"requests.get(urljoin('http://x', {T}))\n"),
    # 18: all assignments count, not the lexically last
    ("PYG021", "def f(cur, c, x):\n    if c:\n        q = 'SELECT a FROM t WHERE a=' + x\n    else:\n        q = 'SELECT 1'\n    cur.execute(q)\n"),
    ("PYG021", "def f(cur, x):\n    q = 'SELECT a FROM t WHERE a=' + x\n    q = q.strip()\n    cur.execute(q)\n"),
])
def test_finding_survives(rule_id, body):
    assert confidence(H + body, rule_id) is not None


@pytest.mark.parametrize("source,expected", [
    ("LIMIT = '9'\nlog(LIMIT)\neval(LIMIT)\n", taint.CONSTANT),  # a call cannot change a str
    ("def f():\n    x = '1'\n    log(x)\n    eval(x)\n", taint.CONSTANT),
    ("x = '1'\ndef g():\n    x = input()\ndef f():\n    eval(x)\n", taint.UNKNOWN),  # a local, not shared
    ("x = '1'\ndef g(x):\n    pass\ndef f():\n    eval(x)\n", taint.UNKNOWN),
    ("x = '1'\nglobals()['x'] = input()\neval(x)\n", taint.UNKNOWN),
])
def test_every_binding_rule(source, expected):
    assert confidence(source, "PYG020") == expected


def test_deep_expression_is_unknown_not_lost():
    assert confidence("a = " + " + ".join(["'x'"] * 3000) + "\neval(a)\n", "PYG020") == taint.UNKNOWN


def test_many_sinks_in_one_function_scale():
    body = "".join(f"    x{i} = request.args['a']\n    cur.execute(x{i})\n" for i in range(1500))
    start = time.perf_counter()
    assert len(scan("from flask import request\ndef f(cur):\n" + body)) == 1500
    assert time.perf_counter() - start < 5  # was 55 s when each sink re-walked the function


# Use-after-free: a path that returned never reaches the use
@pytest.mark.parametrize("source,expected", [
    ("void f(char*p,int e){if(e){free(p);return;}p[0]=1;}", False),
    ("void f(char*p,int e){if(e){free(p);return;}else{p[0]=1;}}", False),
    ("void f(char*p,int e){switch(e){case 1:free(p);return;case 2:p[0]=1;}}", False),
    ("void f(char*p,int e){if(e){free(p);}p[0]=1;}", True),
    ("void f(char*p,int e){if(e){free(p);if(e>1)return;}p[0]=1;}", True),
    ("int f(char*p){free(p);return p[0];}", True),
    ("void f(char*p){free(p);p[0]=1;return;}", True),
])
def test_uaf_early_return(source, expected):
    assert ("PYG111" in {f.rule_id for f in scan(source, "x.c")}) == expected


def test_uaf_cpp_throw():
    source = "void f(char*p,int e){if(e){delete p;throw 1;}p[0]=1;}"
    assert "PYG111" not in {f.rule_id for f in scan(source, "x.cpp")}


# Web rules: precision guards
@pytest.mark.parametrize("source,path", [
    ("DEBUG = True\n", "tool.py"),
    ("import django\nself.debug = True\n", "x.py"),
    ("from flask import Flask\nserver.run(debug=False)\n", "x.py"),
    ("import uvicorn\nuvicorn.run(app, debug=True)\n", "x.py"),
])
def test_debug_stays_quiet(source, path):
    assert "PYG040" not in {f.rule_id for f in scan(source, path)}


@pytest.mark.parametrize("source,path", [
    ("DEBUG = True\n", "settings.py"),
    ("from flask import Flask\napp = Flask(__name__)\napp.debug = True\n", "x.py"),
    ("import flask\napp.config['DEBUG'] = True\n", "x.py"),
])
def test_debug_fires(source, path):
    assert "PYG040" in {f.rule_id for f in scan(source, path)}


@pytest.mark.parametrize("source", [
    "from django.urls import path\nfrom x import csrf_exempt, view\nurls = [path('a', csrf_exempt(view))]\n",
    "@csrf.exempt\ndef f():\n    pass\n",
    "app.config['WTF_CSRF_ENABLED'] = False\n",
])
def test_csrf_fires(source):
    assert "PYG041" in {f.rule_id for f in scan(source)}


def test_mark_safe_confidence():
    assert confidence("from flask import Markup, request\nMarkup(request.args['a'])\n", "PYG042") == taint.TAINTED
    assert confidence("from django.utils.safestring import mark_safe\nmark_safe(v)\n", "PYG042") == taint.UNKNOWN
    assert confidence("from django.utils.safestring import mark_safe\nmark_safe('<b>')\n", "PYG042") is None
