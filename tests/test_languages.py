"""AST rules for JS/TS, Java and Go, and their regex fallback."""
import pytest

import core.go_parser
import core.java_parser
import core.javascript_parser
import core.typescript_parser
from core.analyzer import analyze_source

GO = 'package main\nfunc f(ctx C, db D, x string) {{\n{}\n}}\n'
JAVA = 'class A {{ void f(String x) throws Exception {{\n{}\n}} }}\n'
CP = 'const child_process = require("child_process");\n'


def ids(source, path):
    return sorted(f.rule_id for f in analyze_source(source, path))


VULNERABLE = [
    # PYG204: Express response built from request data
    ("a.js", "app.get('/', (req, res) => { res.send(`<h1>${req.query.q}</h1>`); });", "PYG204"),
    ("a.js", "app.get('/', (req, res) => res.send('<p>Hi ' + name + '</p>'));", "PYG204"),
    ("a.ts", "app.get('/', (req, res) => res.status(200).send(req.query.q));", "PYG204"),
    ("a.js", "http.createServer((req, response) => response.end(`<b>${req.url}</b>`));", "PYG204"),
    # PYG253: Java file path built from runtime data
    ("A.java", "class A { String f(String n) throws Exception { return Files.readString(Paths.get(BASE + n)); } }", "PYG253"),
    ("A.java", "class A { void f(String n) { new File(\"/srv/uploads\", n); } }", "PYG253"),
    ("A.java", "class A { void f(String n) throws Exception { new FileInputStream(dir + \"/\" + n); } }", "PYG253"),
    ("A.java", "class A { void f(String n) { Path.of(\"/data\", n); } }", "PYG253"),
    ("a.js", "eval(x);", "PYG200"),
    ("a.js", "eval('1+' + x);", "PYG200"),
    ("a.js", "new Function('a', x);", "PYG200"),
    ("a.js", "window.eval(x);", "PYG200"),
    ("a.ts", "const y: string = eval(x as string);", "PYG200"),
    ("a.tsx", "const v = <div>{eval(x)}</div>;", "PYG200"),
    ("a.js", "el.innerHTML = x;", "PYG201"),
    ("a.js", "el.innerHTML += '<b>' + x + '</b>';", "PYG201"),
    ("a.js", "document.write(x);", "PYG201"),
    ("a.ts", "(el as HTMLElement).innerHTML = `<b>${x}</b>`;", "PYG201"),
    ("a.js", CP + "child_process.exec('ls ' + x);", "PYG202"),
    ("a.js", CP + "child_process.execSync(`ls ${x}`);", "PYG202"),
    ("a.js", 'const cp = require("node:child_process");\ncp.exec(x, () => {});', "PYG202"),
    ("a.js", 'const { exec: run } = require("child_process");\nrun(x);', "PYG202"),
    ("a.ts", 'import { exec } from "child_process";\nexec(x);', "PYG202"),
    ("a.js", 'require("child_process").exec(x);', "PYG202"),
    ("a.js", "const q = 'SELECT * FROM t WHERE id=' + x;", "PYG203"),
    ("a.js", "const q = `DELETE FROM t WHERE id=${x}`;", "PYG203"),
    ("a.js", "db.query(prefix + x);", "PYG203"),
    ("a.java", JAVA.format("Runtime.getRuntime().exec(x);"), "PYG250"),
    ("a.java", JAVA.format('Runtime rt = Runtime.getRuntime();\nrt.exec("ls " + x);'), "PYG250"),
    ("a.java", JAVA.format('new ProcessBuilder("sh", "-c", x);'), "PYG250"),
    ("a.java", JAVA.format('stmt.executeQuery("SELECT * FROM t WHERE id=" + x);'), "PYG251"),
    ("a.java", JAVA.format('stmt.execute(q + x);'), "PYG251"),
    ("a.java", JAVA.format('String q = "DELETE FROM t WHERE a=" + x + " AND b=1";'), "PYG251"),
    ("a.java", JAVA.format('String q = String.format("SELECT a FROM t WHERE id=%s", x);'), "PYG251"),
    ("a.java", JAVA.format('ObjectInputStream ois = new ObjectInputStream(in);\nois.readObject();'), "PYG252"),
    ("a.java", JAVA.format('new ObjectInputStream(in).readObject();'), "PYG252"),
    ("a.go", GO.format('exec.Command("sh", "-c", "ls "+x)'), "PYG300"),
    ("a.go", GO.format('exec.Command("/bin/bash", "-c", x)'), "PYG300"),
    ("a.go", GO.format('exec.CommandContext(ctx, "sh", "-c", x)'), "PYG300"),
    ("a.go", GO.format('exec.Command(x, "--help")'), "PYG300"),
    ("a.go", GO.format('db.Query(fmt.Sprintf("SELECT * FROM t WHERE id=%s", x))'), "PYG301"),
    ("a.go", GO.format('q := fmt.Sprintf("DELETE FROM t WHERE id=%s", x)'), "PYG301"),
    ("a.go", GO.format('db.Exec("DELETE FROM t WHERE id=" + x)'), "PYG301"),
    ("a.go", GO.format('db.ExecContext(ctx, fmt.Sprintf(tpl, x))'), "PYG301"),
    # child_process bindings
    ("a.js", "const exec = require('child_process').exec;\nexec(cmd);", "PYG202"),
    ("a.js", "const run = require('node:child_process').execSync;\nrun(cmd);", "PYG202"),
    ("a.js", "const exec = util.promisify(require('child_process').exec);\nexec(cmd);", "PYG202"),
    ("a.js", "const cp = require('child_process');\nconst {exec} = cp;\nexec(cmd);", "PYG202"),
    ("a.js", "const cp = require('child_process');\nconst run = promisify(cp.exec);\nrun(cmd);", "PYG202"),
    ("a.js", "const cp = require('child_process');\nconst a = cp;\nconst b = a.exec;\nconst c = b;\nc(cmd);", "PYG202"),
    ("a.js", "const {exec} = await import('child_process');\nexec(cmd);", "PYG202"),
    ("a.js", "const cp = await import('child_process');\ncp.execSync(cmd);", "PYG202"),
    ("a.ts", "import cp, { spawn } from 'child_process';\ncp.exec(cmd);", "PYG202"),
    # incremental SQL
    ("a.js", "let q = 'SELECT * FROM t WHERE a=';\nq += x;\ndb.query(q);", "PYG203"),
    ("a.ts", "let q: string = 'SELECT * FROM t WHERE 1=1';\nq += ' AND a=' + x;\ndb.query(q);", "PYG203"),
    ("a.js", "let q = 'SELECT * FROM t';\nq = q + ' WHERE a=' + x;\ndb.query(q);", "PYG203"),
    ("a.java", JAVA.format('String q = "SELECT a FROM t"; q += " WHERE a=" + x; st.executeQuery(q);'), "PYG251"),
    ("a.java", JAVA.format('String q = "SELECT a FROM t WHERE a=%s".formatted(x); st.executeQuery(q);'), "PYG251"),
    ("a.java", JAVA.format('st.executeQuery(String.join(" ", "SELECT a FROM t WHERE", x));'), "PYG251"),
    ("a.java", JAVA.format('st.executeQuery("SELECT a FROM t WHERE a=".concat(x));'), "PYG251"),
    ("a.java", JAVA.format('StringBuilder sb = new StringBuilder("SELECT a FROM t WHERE a="); sb.append(x); st.executeQuery(sb.toString());'), "PYG251"),
    ("a.java", JAVA.format('StringBuilder sb = new StringBuilder(); sb.append("SELECT a FROM t WHERE a="); sb.append(x);'), "PYG251"),
    ("a.java", JAVA.format('new StringBuilder("SELECT a FROM t WHERE a=").append(x);'), "PYG251"),
    ("a.go", GO.format('q := "SELECT a FROM t"\nq += " WHERE a=" + x\ndb.Query(q)'), "PYG301"),
    ("a.go", GO.format('var q string = "SELECT a FROM t"\nq += x'), "PYG301"),
    ("a.go", GO.format('db.Query(strings.Join([]string{{"SELECT a FROM t", x}}, " "))'), "PYG301"),
    ("a.go", GO.format('fmt.Fprintf(&b, "SELECT a FROM t WHERE a=%s", x)\ndb.Query(b.String())'), "PYG301"),
    ("a.go", GO.format('b.WriteString("SELECT a FROM t WHERE a=")\nb.WriteString(x)'), "PYG301"),
    # receiver tracking and qualified names
    ("a.java", JAVA.format('var rt = Runtime.getRuntime(); rt.exec(x);'), "PYG250"),
    ("a.java", JAVA.format('java.lang.Runtime.getRuntime().exec(x);'), "PYG250"),
    ("a.java", JAVA.format('new java.lang.ProcessBuilder(x).start();'), "PYG250"),
    ("a.java", JAVA.format('ProcessBuilder pb = new ProcessBuilder(); pb.command(x); pb.start();'), "PYG250"),
    ("a.java", JAVA.format('var pb = new ProcessBuilder(); pb.command("sh", "-c", x);'), "PYG250"),
    ("a.java", JAVA.format('var ois = new ObjectInputStream(in); ois.readObject();'), "PYG252"),
    ("a.java", JAVA.format('try (var ois = new java.io.ObjectInputStream(in)) {{ ois.readObject(); }}'), "PYG252"),
    ("a.java", 'class A { public static Object readObject(byte[] d) throws Exception { ObjectInputStream in = new ObjectInputStream(s(d)); return in.readObject(); } }', "PYG252"),
    ("a.java", 'class A { Object readObject(InputStream s) throws Exception { return new ObjectInputStream(s).readObject(); } }', "PYG252"),
    ("a.java", 'class A { private Object readObject(ObjectInputStream in) throws Exception { return in.readObject(); } }', "PYG252"),
    # Go shell forms
    ("a.go", GO.format('exec.Command("sh", args...)'), "PYG300"),
    ("a.go", GO.format('exec.Command("sh", "-ec", x)'), "PYG300"),
    ("a.go", GO.format('exec.Command("bash", "-ce", x)'), "PYG300"),
    # log-looking text is still SQL at a real sink
    ("a.js", "db.query('SELECT a FROM t WHERE a=' + x);", "PYG203"),
    ("a.js", "this.pool.query(a + b);", "PYG203"),
    ("a.java", JAVA.format('connection.prepareStatement(a + b);'), "PYG251"),
    ("a.go", GO.format('tx.Exec(a + b)'), "PYG301"),
    ("a.go", GO.format('cache.ExecContext(ctx, a + b)'), "PYG301"),
    # spawn with a shell, knex.raw, insertAdjacentHTML, JPA queries
    ("a.js", "const { spawn } = require('child_process');\nspawn(req.query.cmd, { shell: true });", "PYG202"),
    ("a.js", CP + "child_process.spawnSync(cmd, ['-l'], { cwd, shell });", "PYG202"),
    ("a.js", "knex.raw('select * from u where id = ' + id);", "PYG203"),
    ("a.js", "el.insertAdjacentHTML('beforeend', userHtml);", "PYG201"),
    ("a.java", JAVA.format('em.createQuery("from User where name = \'" + x + "\'");'), "PYG251"),
    ("a.java", JAVA.format('em.createQuery(q + x);'), "PYG251"),
    ("a.java", JAVA.format('entityManager.createNativeQuery(q + x);'), "PYG251"),
    # a shell joins every argument, not just the command
    ("a.js", "const { spawn } = require('child_process');\nspawn('git', ['log', x], { shell: true });", "PYG202"),
    ("a.ts", "import { spawn } from 'child_process';\nspawn(cmd, { shell: true } as SpawnOptions);", "PYG202"),
    ("a.ts", "import { spawn } from 'child_process';\nspawn(cmd, ({ shell: !0 }) satisfies SpawnOptions);", "PYG202"),
]

SAFE = [
    # PYG204
    ("a.js", "app.get('/', (req, res) => res.send('<h1>Hello</h1>'));"),
    ("a.js", "app.get('/', (req, res) => res.send(user));"),
    ("a.js", "app.get('/', (req, res) => res.json({ q: req.query.q }));"),
    ("a.js", "socket.send('id=' + id);"),
    # PYG253
    ("A.java", "class A { void f() { new File(CONFIG_DIR + \"/app.conf\"); } }"),
    ("A.java", "class A { void f(String p) { new File(p); } }"),
    ("A.java", "class A { void f() { Paths.get(\"/etc\", \"hosts\"); } }"),
    ("A.java", "class A { String f(String n) throws Exception { Path p = Paths.get(BASE, n).normalize(); if (!p.startsWith(BASE)) throw new SecurityException(); return Files.readString(p); } }"),
    ("a.js", "eval('1+1');"),
    ("a.js", "eval(`1+1`);"),
    ("a.js", "eval('1' + '+1');"),
    ("a.js", "new Function('a', 'return a');"),
    ("a.ts", "eval('1' as string);"),
    ("a.js", "evaluate(x);"),
    ("a.js", "el.innerHTML = '';"),
    ("a.js", "el.innerHTML = ok ? '<b>a</b>' : '<i>b</i>';"),
    ("a.js", "el.innerHTML = DOMPurify.sanitize(x);"),
    ("a.js", "el.textContent = x;"),
    ("a.js", "document.write('<b>hi</b>');"),
    ("a.js", CP + "child_process.exec('ls -l');"),
    ("a.js", CP + "child_process.exec('ls', (err) => { log(err); });"),
    ("a.js", CP + "/^a/.exec(x);\nconst re = /b/;\nre.exec(x);"),
    ("a.js", "const q = 'SELECT * FROM t WHERE id=' + '1';"),
    ("a.js", "const q = `SELECT * FROM t`;"),
    ("a.js", "db.query('SELECT * FROM t WHERE id=$1', [x]);"),
    ("a.js", "const r = sql`SELECT * FROM t WHERE id=${x}`;"),
    ("a.js", "const m = 'Select an option: ' + x;"),
    ("a.js", "new Foo('a' + x);"),
    ("a.java", JAVA.format('Runtime.getRuntime().exec("ls");')),
    ("a.java", JAVA.format('Runtime.getRuntime().exec(new String[]{{"ls", "-l"}});')),
    ("a.java", JAVA.format('new ProcessBuilder("ls", "-l");')),
    ("a.java", JAVA.format('new ProcessBuilder(List.of("ls", "-l"));')),
    ("a.java", JAVA.format('tool.exec(x);')),
    ("a.java", JAVA.format('stmt.executeQuery("SELECT 1");')),
    ("a.java", JAVA.format('stmt.execute("SELECT " + "1");')),
    ("a.java", JAVA.format('PreparedStatement p = c.prepareStatement("SELECT * FROM t WHERE id=?");\np.setString(1, x);')),
    ("a.java", JAVA.format('String m = "Select an option: " + x;')),
    ("a.java", JAVA.format('reader.readObject();')),
    ("a.java", 'class A { private void readObject(ObjectInputStream in) throws Exception {\nin.defaultReadObject();\nin.readObject();\n} }\n'),
    ("a.go", GO.format('exec.Command("ls", "-l")')),
    ("a.go", GO.format('exec.Command("sh", "-c", "ls -l")')),
    ("a.go", GO.format('exec.Command("git", "log", x)')),
    ("a.go", GO.format('db.Query("SELECT * FROM t WHERE id=$1", x)')),
    ("a.go", GO.format('db.Query(fmt.Sprintf("SELECT * FROM t LIMIT %d", 10))')),
    ("a.go", GO.format('m := fmt.Sprintf("Select an option: %s", x)')),
    # child_process names that are not child_process
    ("a.js", "const exec = (x) => x;\nexec(a);"),
    ("a.js", "const { exec } = require('./mine');\nexec(a);"),
    ("a.js", "import { exec } from './mine';\nexec(a);"),
    # SQL-looking messages
    ("a.js", "console.log('Select name from ' + x);"),
    ("a.js", "throw new Error('Update t set a failed: ' + e);"),
    ("a.js", "const msg = `delete from cart: ${item}`;"),
    ("a.java", JAVA.format('log.info("select a from t: " + x);')),
    ("a.java", JAVA.format('throw new IllegalStateException("delete from t failed " + x);')),
    ("a.go", GO.format('msg := fmt.Sprintf("select a from b: %s", x)')),
    ("a.go", GO.format('log.Println(fmt.Sprintf("select a from b %s", x))')),
    # sink name without a database receiver
    ("a.js", "req.query(a + b);"),
    ("a.js", "app.query(a + b);"),
    ("a.java", JAVA.format('executor.execute(a + b);')),
    ("a.go", GO.format('cache.Exec(a + b)')),
    ("a.go", GO.format('worker.Exec(a + b)')),
    # += on something that is not SQL, or adds nothing at runtime
    ("a.js", "let t = 'hello';\nt += x;"),
    ("a.js", "let q = 'SELECT a FROM t';\nq += ' WHERE b=1';"),
    ("a.java", JAVA.format('String q = "SELECT a FROM t"; q += " LIMIT 1";')),
    ("a.go", GO.format('q := "SELECT a FROM t"\nq += " LIMIT 1"')),
    ("a.java", JAVA.format('StringBuilder sb = new StringBuilder("hello"); sb.append(x);')),
    ("a.go", GO.format('strings.Join([]string{"SELECT a FROM t", "LIMIT 1"}, " ")')),
    # shells without a command in a runtime value
    ("a.go", GO.format('exec.Command("sh", "-x", "run.sh", x)')),
    ("a.go", GO.format('exec.Command("ls", args...)')),
    ("a.js", "const { spawn } = require('child_process');\nspawn('ls', [x]);"),
    ("a.js", "const { spawn } = require('child_process');\nspawn(cmd, [x]);"),
    ("a.js", "const { spawn } = require('child_process');\nspawn(cmd, { shell: false });"),
    ("a.js", "spawn(cmd, { shell: true });"),
    ("a.js", CP + "const re = /a/;\nre.exec(x);\nre.spawn(x, { shell: true });"),
    ("a.js", "knex.raw('select 1');"),
    ("a.js", "el.insertAdjacentHTML('beforeend', '<b>x</b>');"),
    ("a.js", "el.insertAdjacentHTML('beforeend', DOMPurify.sanitize(x));"),
    ("a.java", JAVA.format('em.createQuery("from User u where u.id = :id");')),
    ("a.java", JAVA.format('analyzer.createQuery("title:" + x);')),
    ("a.js", "const { spawn } = require('child_process');\nspawn('git', ['log', '-1'], { shell: true });"),
    ("a.js", "const { spawn } = require('child_process');\nspawn(cmd, [x], { shell: !1 });"),
]


@pytest.mark.parametrize("path,source,rule", VULNERABLE)
def test_vulnerable(path, source, rule):
    findings = [f for f in analyze_source(source, path)]
    assert [f.rule_id for f in findings] == [rule]
    assert 0 < findings[0].confidence <= 1
    assert findings[0].col is not None and findings[0].code


@pytest.mark.parametrize("path,source", SAFE)
def test_safe(path, source):
    assert ids(source, path) == []


def test_ts_detected_when_extension_sends_javascript():
    # src/extension.ts maps typescript to "javascript"; type syntax must still parse
    findings = analyze_source("function f(a: string): void { eval(a); }", "a.ts", "javascript")
    assert [(f.rule_id, f.language) for f in findings] == [("PYG200", "typescript")]


def test_literal_rule_sinks_do_not_leak_across_languages():
    assert ids("void f(char*a){char b[9];strcpy(b,a);}", "a.js") == []
    assert ids("void f(char*a){char b[9];strcpy(b,a);}", "a.c") == ["PYG100"]


@pytest.mark.parametrize("path,source,rule", [
    ("a.js", "// pyguard: disable-next-line PYG200\neval(x);", "PYG200"),
    ("a.go", GO.format('// pyguard: disable-next-line CWE-78\nexec.Command(x)'), "PYG300"),
    ("a.java", JAVA.format('// pyguard: disable-next-line PYG250\nRuntime.getRuntime().exec(x);'), "PYG250"),
    ("a.java", JAVA.format('/* pyguard: disable PYG250 */\nRuntime.getRuntime().exec(x);'), "PYG250"),
])
def test_suppression(path, source, rule):
    assert ids(source, path) == []


def test_secrets_still_reported_next_to_ast_rules():
    assert ids('const password = "hunter2hunter2";\neval(x);', "a.js") == ["PYG200", "PYG900"]


def test_no_pyg950_overlap_when_ast_runs():
    assert ids(CP + "child_process.exec(x);\nchild_process.exec('ls');", "a.js") == ["PYG202"]


@pytest.mark.parametrize("source", [
    "const q = `SELECT a FROM t WHERE a=${a}` + ' AND b=' + b;",
    "const q = ('SELECT a FROM t WHERE a=' + a) + ' AND b=' + b;",
    "db.query(`SELECT a FROM t WHERE a=${`${x}`}`);",
])
def test_one_query_reports_once(source):
    assert ids(source, "a.js") == ["PYG203"]


def test_sql_part_of_a_chain_that_does_not_qualify_still_reports():
    assert ids("const q = prefix + `SELECT a FROM t WHERE a=${x}`;", "a.js") == ["PYG203"]


@pytest.mark.parametrize("path", ["a.mts", "a.cts"])
@pytest.mark.parametrize("language", ["", "javascript"])
def test_mts_and_cts_are_typescript(path, language):
    from core.language_parser import EXT_MAP
    source = "function f(a: string): void { const b: string = a as string; eval(b); }\ninterface X { y: number }\n"
    assert EXT_MAP[path[1:]] == "typescript"
    assert [(f.rule_id, f.language) for f in analyze_source(source, path, language)] == [("PYG200", "typescript")]


def test_form_feed_does_not_shift_secret_lines():
    source = 'x=1\n\f\npassword="hunter2hunter2hunter2"\n'
    assert [(f.rule_id, f.line) for f in analyze_source(source, "a.py")] == [("PYG001", 3)]
    assert [f.line for f in analyze_source(source, "a.php")] == [3]


def test_carriage_return_still_ends_a_line_for_regex_scans():
    assert [f.line for f in analyze_source('x=1\rpassword="hunter2hunter2hunter2"\r', "a.php")] == [2]


def _crash(monkeypatch, module_name):
    """Make every call of one rule raise, wherever the runner holds it."""
    import engine.rule_engine as engine

    def boom(node, ctx=None):
        raise RuntimeError("secret text")

    boom.__module__ = module_name
    for metas in (*engine._DISPATCH.values(), *(m for d in engine._TS_DISPATCH.values() for m in d.values()), engine._ALL_RULES):
        for meta in metas:
            if meta.fn.__module__ == module_name:
                monkeypatch.setattr(meta, "fn", boom)


@pytest.mark.parametrize("module,path,source,survivor", [
    ("rules.dangerous_builtins", "a.py", "# pyguard: disable-all\nimport os\nos.system(x)\neval(x)\n", None),
    ("rules.dangerous_builtins", "a.py", "import os\nos.system(x)\neval(x)\n", "PYG009"),
    ("rules.js_code_injection", "a.js", "// pyguard: disable-all\neval(x);\n", None),
    ("rules.js_code_injection", "a.js", "el.innerHTML = x;\neval(x);\n", "PYG201"),
])
def test_rule_crash_is_an_unsuppressible_error(monkeypatch, module, path, source, survivor):
    _crash(monkeypatch, module)
    findings = analyze_source(source, path, min_confidence=0.1)
    errors = [f for f in findings if f.rule_id == "PYGERR"]
    assert len(errors) == 1 and module in errors[0].description
    assert "secret text" not in errors[0].description  # exception messages may quote source
    assert not survivor or survivor in {f.rule_id for f in findings}


def test_two_rules_crashing_on_one_line_are_both_named(monkeypatch):
    _crash(monkeypatch, "rules.js_code_injection")
    _crash(monkeypatch, "rules.js_dom_xss")
    errors = [f for f in analyze_source("eval(x); document.write(x);\n", "a.js") if f.rule_id == "PYGERR"]
    assert sorted(e.description.split()[1] for e in errors) == ["rules.js_code_injection", "rules.js_dom_xss"]


@pytest.mark.parametrize("path,source", [
    ("a.py", "a = " + " + ".join(["'x'"] * 3000) + "\neval(a)\n"),
    ("a.js", "eval(" + " + ".join(["'x'"] * 3000) + ");\n"),
])
def test_deep_expression_never_reads_clean(path, source):
    assert ids(source, path)


@pytest.mark.parametrize("module,flag,path,source", [
    (core.javascript_parser, "_JS_AVAILABLE", "a.js", "eval(x);"),
    (core.typescript_parser, "_TS_AVAILABLE", "a.ts", "eval(x);"),
    (core.java_parser, "_JAVA_AVAILABLE", "a.java", "Runtime.getRuntime().exec(x);"),
    (core.go_parser, "_GO_AVAILABLE", "a.go", "exec.Command(x)"),
])
def test_missing_grammar_runs_regex_and_reports_skipped_ast(monkeypatch, module, flag, path, source):
    monkeypatch.setattr(module, flag, False)
    assert ids(source, path) == ["PYG950", "PYGERR"]
    error = next(f for f in analyze_source(f"// pyguard: disable-all\n{source}", path))
    assert error.rule_id == "PYGERR" and "grammar" in error.description


@pytest.mark.parametrize("path,source", [("a.php", "<?php system($x);"), ("a.rs", "Command::new(x);")])
def test_php_and_rust_stay_on_regex(path, source):
    assert ids(source, path) == ["PYG950"]


@pytest.mark.parametrize("name,expected", [
    ("js_injection_test.js", {"PYG200", "PYG202"}),
    ("java_injection_test.java", {"PYG250"}),
    ("go_injection_test.go", {"PYG300"}),
])
def test_samples_produce_ast_findings(name, expected):
    from pathlib import Path
    path = Path(__file__).resolve().parent.parent / "samples" / name
    assert {f.rule_id for f in analyze_source(path.read_text(), str(path))} >= expected


@pytest.mark.parametrize("source", [
    "x = eval(a)\n",
    "y = 'é'; x = eval(a)\r\nz = 1\n",
    "a = 1\f\nx = eval(\n    a,\n)\n",
])
def test_python_snippet_matches_ast_segment(source):
    import ast
    tree = ast.parse(source)
    call = next(n for n in ast.walk(tree) if isinstance(n, ast.Call))
    assert ast.get_source_segment(source, call).strip() in {f.code for f in analyze_source(source, "a.py")}
