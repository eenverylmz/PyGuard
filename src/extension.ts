import * as vscode from "vscode";
import * as cp from "child_process";
import * as path from "path";
import { CLOUD_PROVIDERS, currentProvider, ensureApiKey, setApiKey, clearApiKey, selectProvider, selectAiModel, aiLabel } from "./aiKey";
import { PyGuardSidebarProvider } from "./SidebarProvider";

// ── Diagnostics ────────────────────────────────────────────────────────────────
const diagnosticCollection =
  vscode.languages.createDiagnosticCollection("pyguard");

// ── Helpers ────────────────────────────────────────────────────────────────────

function getPythonPath(): string {
  const cfg = vscode.workspace.getConfiguration("pyguard");
  return cfg.get<string>("pythonPath", "python3").trim() || "python3";
}

function getBridgePath(context: vscode.ExtensionContext): string {
  return path.join(context.extensionPath, "vscode_bridge.py");
}

function severityToDiagnostic(severity: string): vscode.DiagnosticSeverity {
  switch (severity.toLowerCase()) {
    case "critical":
    case "high":
      return vscode.DiagnosticSeverity.Error;
    case "medium":
      return vscode.DiagnosticSeverity.Warning;
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

// ── Persistent Bridge Process ─────────────────────────────────────────────────

interface InflightScan {
  tag: number;
  settle: (error: string | null, findings?: Finding[], hidden?: number) => void;
}

let _bridge: cp.ChildProcess | null = null;
let _inflight: InflightScan | null = null;

function getBridge(shell: string, bridge: string): cp.ChildProcess {
  if (_bridge) return _bridge;

  const proc = cp.spawn(shell, [bridge], {
    cwd: path.dirname(bridge),
    stdio: ["pipe", "pipe", "pipe"],
  });
  _bridge = proc;

  let stdout = "";
  let stderrTail = "";

  const onDead = (reason: string) => {
    if (_bridge !== proc) return;  // already replaced, or killed on purpose
    _bridge = null;
    _inflight?.settle(stderrTail ? `${reason}: ${stderrTail}` : reason);
  };

  proc.stdout!.on("data", (d: Buffer) => {
    stdout += d.toString();
    let nl: number;
    while ((nl = stdout.indexOf("\n")) !== -1) {
      const line = stdout.slice(0, nl).trim();
      stdout = stdout.slice(nl + 1);
      if (line) onBridgeLine(line);
    }
  });

  proc.stderr!.on("data", (d: Buffer) => {
    console.error("[PyGuard] bridge stderr:", d.toString().trim());
    stderrTail = (stderrTail + d.toString()).slice(-500).trim();
  });

  // A write to a dead child fails asynchronously; "close" below reports it.
  proc.stdin!.on("error", (err) => console.error("[PyGuard] bridge write error:", err));
  proc.on("error", (err) => onDead(`could not start '${shell}' (${err.message})`));
  proc.on("close", (code) => onDead(`the Python bridge exited with code ${code}`));

  return proc;
}

function onBridgeLine(line: string) {
  let resp: any;
  try {
    resp = JSON.parse(line);
  } catch {
    console.error("[PyGuard] unreadable bridge output:", line.slice(0, 200));
    return;
  }
  if (!_inflight) return;
  // A tag that differs is the late answer to a request that already gave up.
  if (resp._tag !== undefined && resp._tag !== _inflight.tag) return;
  if (resp.error) {
    _inflight.settle(String(resp.error));  // e.g. an invalid .pyguard.toml
  } else if (Array.isArray(resp.findings)) {
    _inflight.settle(null, resp.findings, resp.hidden);
  } else {
    _inflight.settle("the Python bridge sent an unexpected response");
  }
}

export function killBridge() {
  if (_bridge) {
    const proc = _bridge;
    _bridge = null;
    proc.stdin?.end();
    proc.kill();
  }
}

// ── Debounce ───────────────────────────────────────────────────────────────────

let _debounceTimer: ReturnType<typeof setTimeout> | null = null;
let _pendingDoc: vscode.TextDocument | null = null;
const DEBOUNCE_MS = 400;

function debouncedRun(
  document: vscode.TextDocument,
  context: vscode.ExtensionContext,
  sidebar: PyGuardSidebarProvider
) {
  _pendingDoc = document;
  if (_debounceTimer) {
    clearTimeout(_debounceTimer);
  }
  _debounceTimer = setTimeout(() => {
    if (_pendingDoc) {
      runAnalysis(_pendingDoc, context, sidebar);
    }
    _debounceTimer = null;
    _pendingDoc = null;
  }, DEBOUNCE_MS);
}

// ── Core analysis ──────────────────────────────────────────────────────────────

interface Finding {
  rule_id: string;
  name: string;
  severity: string;
  description: string;
  line: number;
  col?: number;
  end_line?: number;
  end_col?: number;
  code: string;
  cwe?: string;
  file_path?: string;
  language?: string;
  confidence?: number | null;
  id?: string;  // unique within what the sidebar shows, set by withIds
  suppressible?: boolean;  // false: vscode_bridge.py found a directive above this line would not work
  ai?: { risk: string; fix: string; provider: string };
}

let _busying = false;
let _nextTag = 0;
let _failureShown = false;
const _queued = new Map<string, vscode.TextDocument>();  // saved during a scan, latest per file

const BRIDGE_TIMEOUT_MS = 15000;

// VS Code language id -> scanner language; unlisted ids fall back to the file extension.
const LANGUAGE_MAP: Record<string, string> = {
  python: "python", javascript: "javascript", typescript: "javascript",
  javascriptreact: "javascript", typescriptreact: "javascript",
  java: "java", php: "php", go: "go", rust: "rust",
  c: "c", cpp: "cpp", csharp: "csharp",
};

// One bridge request. The caller holds _busying, as the bridge answers one at a time.
function requestScan(
  source: string,
  fileName: string,
  language: string,
  context: vscode.ExtensionContext,
  done: (error: string | null, findings: Finding[], hidden: number) => void,
  scanRoot?: string
): void {
  const tag = ++_nextTag;

  const settle = (error: string | null, findings: Finding[] = [], hidden = 0) => {
    clearTimeout(timer);
    _inflight = null;
    done(error, findings, hidden);
  };

  const timer = setTimeout(() => {
    killBridge();  // a stuck analysis would otherwise delay every later scan
    settle(`analysis timed out after ${BRIDGE_TIMEOUT_MS / 1000}s`);
  }, BRIDGE_TIMEOUT_MS);

  _inflight = { tag, settle };

  try {
    const b = getBridge(getPythonPath(), getBridgePath(context));
    const min_confidence = vscode.workspace.getConfiguration("pyguard").get<number>("minConfidence") ?? 0;
    b.stdin!.write(JSON.stringify({
      source, file_path: fileName, language, min_confidence, scan_root: scanRoot, _tag: tag,
    }) + "\n");
  } catch (e) {
    settle(`could not start the Python bridge (${e instanceof Error ? e.message : e})`);
  }
}

function runQueued(context: vscode.ExtensionContext, sidebar: PyGuardSidebarProvider) {
  const next = _queued.entries().next();
  if (!next.done) {
    _queued.delete(next.value[0]);
    runAnalysis(next.value[1], context, sidebar);
  }
}

function runAnalysis(
  document: vscode.TextDocument,
  context: vscode.ExtensionContext,
  sidebar: PyGuardSidebarProvider
): void {
  if (_busying) {
    _queued.set(document.uri.toString(), document);
    return;
  }
  _busying = true;
  sidebar.setStatus("scanning");

  const source = document.getText();
  const language = LANGUAGE_MAP[document.languageId] ?? "generic";

  requestScan(source, document.fileName, language, context, (error, findings, hidden) => {
    _busying = false;
    if (error) reportScanFailure(error, sidebar);
    else showFindings(document, source, findings, hidden, context, sidebar);
    runQueued(context, sidebar);
  });
}

// A failed scan says nothing about the file, so its old diagnostics stay.
function reportScanFailure(message: string, sidebar: PyGuardSidebarProvider) {
  const text = `PyGuard could not analyze the file: ${message}`;
  console.error("[PyGuard]", text);
  sidebar.setStatus("error", text);
  vscode.window.setStatusBarMessage("$(shield) PyGuard: ❌ Scan failed", 5000);
  if (!_failureShown) {
    _failureShown = true;
    vscode.window.showErrorMessage(text);
  }
}

// Python and tree-sitter columns are UTF-8 bytes, VS Code ranges are UTF-16 units.
function utf16Col(lines: string[], line: number, byteCol: number): number {
  const text = lines[line];
  if (text === undefined) return byteCol;
  return Buffer.from(text, "utf8").subarray(0, byteCol).toString("utf8").length;
}

function toDiagnostics(source: string, findings: Finding[]): vscode.Diagnostic[] {
  const lines = source.split("\n");
  return findings.map((f) => {
    const ln = Math.max(0, (f.line ?? 1) - 1);
    const endLn = f.end_line ? f.end_line - 1 : ln;
    const col = utf16Col(lines, ln, f.col ?? 0);
    const diag = new vscode.Diagnostic(
      new vscode.Range(ln, col, endLn, f.end_col != null ? utf16Col(lines, endLn, f.end_col) : col + 1),
      f.cwe ? `[PyGuard] ${f.name} [${f.cwe}] — ${f.description}` : `[PyGuard] ${f.name} — ${f.description}`,
      severityToDiagnostic(f.severity)
    );
    diag.source = "PyGuard";
    diag.code = f.rule_id;
    return diag;
  });
}

// "rule:line" (0-based) of findings whose suppress comment would not work, by document.
const _noSuppress = new Map<string, Set<string>>();

function publishDiagnostics(uri: vscode.Uri, source: string, findings: Finding[]) {
  diagnosticCollection.set(uri, toDiagnostics(source, findings));
  _noSuppress.set(uri.toString(), new Set(
    findings.filter((f) => f.suppressible === false).map((f) => `${f.rule_id}:${f.line - 1}`)
  ));
}

function hiddenNote(hidden: number): string {
  return hidden > 0 ? `, ${hidden} hidden by .pyguard.toml` : "";
}

function withIds(findings: Finding[]): Finding[] {
  return findings.map((f, i) => ({ ...f, id: `${f.rule_id}:${f.line}:${f.col}:${i}` }));
}

// The last workspace scan by file. A later single-file scan refreshes its entry, so the
// sidebar keeps the whole list instead of collapsing to that one file.
let _workspace: Map<string, Finding[]> | null = null;
let _workspaceHidden = new Map<string, number>(); // per file, so a rescan replaces its count
const sum = (counts: Map<string, number>) => [...counts.values()].reduce((a, b) => a + b, 0);

function showFindings(
  document: vscode.TextDocument,
  source: string,
  findings: Finding[],
  hidden: number,
  context: vscode.ExtensionContext,
  sidebar: PyGuardSidebarProvider
) {
  _failureShown = false;
  cancelAi();

  publishDiagnostics(document.uri, source, findings);
  _workspace?.set(document.fileName, findings);
  if (_workspace) _workspaceHidden.set(document.fileName, hidden);
  const shown = withIds(_workspace ? [..._workspace.values()].flat() : findings);
  sidebar.updateFindings(shown, _workspace ? sum(_workspaceHidden) : hidden);
  sidebar.setStatus("ready");

  if (findings.length > 0) {
    // Async AI — non-blocking
    const scanned = _workspace ? shown.filter((f) => f.file_path === document.fileName) : shown;
    runAiExplain(scanned, shown, context, sidebar);
    vscode.window.setStatusBarMessage(`$(shield) PyGuard: ⚠️ ${findings.length} finding(s)${hiddenNote(hidden)}`, 5000);
  } else {
    vscode.window.setStatusBarMessage(`$(shield) PyGuard: ✅ Clean${hiddenNote(hidden)}`, 4000);
  }
}

// ── Workspace scan ─────────────────────────────────────────────────────────────

// Same extensions as core/language_parser.py: EXT_MAP.
const WORKSPACE_INCLUDE = "**/*.{py,c,h,cpp,cc,cxx,hpp,hxx,cs,js,mjs,cjs,jsx,ts,tsx,mts,cts,java,php,phtml,go,rs}";
const WORKSPACE_EXCLUDE = "**/{node_modules,venv,.venv,.git,dist}/**";

let _workspaceRunning = false;

async function scanWorkspace(context: vscode.ExtensionContext, sidebar: PyGuardSidebarProvider) {
  if (_workspaceRunning) {
    vscode.window.showInformationMessage("PyGuard: a workspace scan is already running.");
    return;
  }
  _workspaceRunning = true;
  try {
    await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: "PyGuard: Scanning workspace", cancellable: true },
      (progress, token) => scanWorkspaceFiles(progress, token, context, sidebar)
    );
  } finally {
    _workspaceRunning = false;
  }
}

async function scanWorkspaceFiles(
  progress: vscode.Progress<{ message?: string; increment?: number }>,
  token: vscode.CancellationToken,
  context: vscode.ExtensionContext,
  sidebar: PyGuardSidebarProvider
) {
  const files = await vscode.workspace.findFiles(WORKSPACE_INCLUDE, WORKSPACE_EXCLUDE, undefined, token);
  if (files.length === 0) {
    if (!token.isCancellationRequested) vscode.window.showInformationMessage("PyGuard: no supported files in this workspace.");
    return;
  }

  // shortcut: polls for the running single-file scan, bounded by BRIDGE_TIMEOUT_MS; a promise queue would replace _busying
  while (_busying) {
    if (token.isCancellationRequested) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  _busying = true;  // saves made meanwhile wait in _queued
  sidebar.setStatus("scanning");
  cancelAi();

  const results = new Map<string, Finding[]>();
  const hiddenByFile = new Map<string, number>();
  const failures: string[] = [];
  let scanned = 0;
  let hidden = 0;

  for (const uri of files) {
    if (token.isCancellationRequested) break;
    const name = vscode.workspace.asRelativePath(uri);
    progress.report({ message: `${scanned + 1}/${files.length} ${name}`, increment: 100 / files.length });
    try {
      const source = Buffer.from(await vscode.workspace.fs.readFile(uri)).toString("utf8");
      const scanRoot = vscode.workspace.getWorkspaceFolder(uri)?.uri.fsPath;
      const findings = await new Promise<Finding[]>((resolve, reject) => {
        requestScan(source, uri.fsPath, "", context, (error, found, hiddenHere) => {
          hidden += hiddenHere;
          if (error) reject(new Error(error));
          else { hiddenByFile.set(uri.fsPath, hiddenHere); resolve(found); }
        }, scanRoot);
      });
      publishDiagnostics(uri, source, findings);
      results.set(uri.fsPath, findings);  // also when empty: a cancelled scan merges it over an older entry
    } catch (e) {
      failures.push(`${name}: ${e instanceof Error ? e.message : e}`);
    }
    scanned++;
  }

  // Cancelling after the last file changes nothing: the scan is complete.
  const cancelled = scanned < files.length;
  if (!cancelled) { _workspace = results; _workspaceHidden = hiddenByFile; }
  else if (_workspace) {
    results.forEach((found, file) => _workspace!.set(file, found));
    hiddenByFile.forEach((n, file) => _workspaceHidden.set(file, n));
  }
  _busying = false;
  sidebar.updateFindings(withIds([...(_workspace ?? results).values()].flat()), sum(_workspace ? _workspaceHidden : hiddenByFile));

  const total = [...results.values()].reduce((n, list) => n + list.length, 0);
  const summary = `${total} finding(s) in ${scanned} of ${files.length} file(s)${hiddenNote(hidden)}`;
  if (cancelled) {
    const text = `Workspace scan cancelled: ${summary}${failures.length > 0 ? `, ${failures.length} failed` : ""}.`;
    sidebar.setStatus("cancelled", text);
    vscode.window.showInformationMessage(`PyGuard: ${text}`);
  } else if (failures.length > 0) {
    sidebar.setStatus("error", `PyGuard could not scan ${failures.length} file(s). First: ${failures[0]}`);
    vscode.window.showErrorMessage(`PyGuard: ${summary}, ${failures.length} failed. First: ${failures[0]}`);
  } else {
    sidebar.setStatus("ready");
    vscode.window.setStatusBarMessage(`$(shield) PyGuard: ${summary}`, 5000);
  }
  runQueued(context, sidebar);
}

// ── Code actions ───────────────────────────────────────────────────────────────

const HASH_COMMENT_LANGUAGES = new Set([
  "python", "shellscript", "ruby", "perl", "yaml", "toml", "dockerfile", "makefile", "properties",
]);

// Null when the language has no line comment core/analyzer.py would recognise.
function commentPrefix(languageId: string): string | null {
  if (HASH_COMMENT_LANGUAGES.has(languageId)) return "#";
  return languageId in LANGUAGE_MAP ? "//" : null;
}

function suppressAction(document: vscode.TextDocument, diag: vscode.Diagnostic, rule: string, prefix: string) {
  const action = new vscode.CodeAction(`PyGuard: suppress this rule on this line (${rule})`, vscode.CodeActionKind.QuickFix);
  const line = diag.range.start.line;
  const edit = new vscode.WorkspaceEdit();
  // A second directive above would push the first one off the line it covers, so extend it.
  const above = line > 0 ? document.lineAt(line - 1).text : "";
  const existing = /pyguard:\s*disable-next-line\s+[\w-]+(?:\s*,\s*[\w-]+)*/i.exec(above);
  if (existing) {
    edit.insert(document.uri, new vscode.Position(line - 1, existing.index + existing[0].length), `, ${rule}`);
  } else {
    const text = document.lineAt(line).text;
    const indent = text.slice(0, text.length - text.trimStart().length);
    const eol = document.eol === vscode.EndOfLine.CRLF ? "\r\n" : "\n";
    edit.insert(document.uri, new vscode.Position(line, 0), `${indent}${prefix} pyguard: disable-next-line ${rule}${eol}`);
  }
  action.edit = edit;
  action.diagnostics = [diag];
  return action;
}

// A single argument only: safe_load takes no Loader, and the nested-paren part keeps yaml.load(f.read()) in.
const YAML_LOAD_RE = /\byaml\.load(?=\((?:[^(),]|\([^(),]*\))*\))/;
const VERIFY_FALSE_RE = /,\s*verify\s*=\s*False\b|\bverify\s*=\s*False\s*,\s*|\bverify\s*=\s*False\b/;

const QUICK_FIXES: Record<string, { title: string; pattern: RegExp; replacement: string } | undefined> = {
  PYG003: { title: "PyGuard: use yaml.safe_load", pattern: YAML_LOAD_RE, replacement: "yaml.safe_load" },
  PYG025: { title: "PyGuard: remove verify=False", pattern: VERIFY_FALSE_RE, replacement: "" },
};

function quickFix(document: vscode.TextDocument, diag: vscode.Diagnostic, rule: string) {
  const fix = QUICK_FIXES[rule];
  if (!fix) return null;
  for (let l = diag.range.start.line; l <= diag.range.end.line; l++) {
    const match = fix.pattern.exec(document.lineAt(l).text);
    if (!match) continue;
    const action = new vscode.CodeAction(fix.title, vscode.CodeActionKind.QuickFix);
    action.edit = new vscode.WorkspaceEdit();
    action.edit.replace(
      document.uri,
      new vscode.Range(l, match.index, l, match.index + match[0].length),
      fix.replacement
    );
    action.diagnostics = [diag];
    action.isPreferred = true;
    return action;
  }
  return null;
}

function provideCodeActions(document: vscode.TextDocument, _range: vscode.Range, ctx: vscode.CodeActionContext) {
  const prefix = commentPrefix(document.languageId);
  const blocked = _noSuppress.get(document.uri.toString());
  const actions: vscode.CodeAction[] = [];
  const seen = new Set<string>();
  for (const diag of ctx.diagnostics) {
    const rule = String(diag.code);
    const key = `${rule}:${diag.range.start.line}`;
    if (diag.source !== "PyGuard" || rule === "PYGERR" || seen.has(key)) continue;  // PYGERR cannot be suppressed
    seen.add(key);
    const fix = quickFix(document, diag, rule);
    if (fix) actions.push(fix);
    if (prefix && !blocked?.has(key)) actions.push(suppressAction(document, diag, rule, prefix));
  }
  return actions;
}

// ── AI Integration ────────────────────────────────────────────────────────────

// Above the HTTP timeouts in ai/ollama_client.py and ai/openrouter_client.py, or a slow local model gets killed mid-answer.
const AI_KILL_MS = 130000;

// The sidebar shows only the latest scan, so a newer scan makes any running AI job pointless.
let _aiGeneration = 0;
let _aiProc: cp.ChildProcess | null = null;

let _aiErrorShown: string | null = null;

// AI runs on every save, so a persistent failure is shown once.
function reportAiError(message: string) {
  console.error("[PyGuard] AI:", message);
  if (message === _aiErrorShown) return;
  _aiErrorShown = message;
  vscode.window.showWarningMessage(`PyGuard AI: ${message}`);
}

function cancelAi() {
  _aiGeneration++;
  _aiProc?.kill();
  _aiProc = null;
}

// Environment for ai_on_save.py: provider, model and key from the settings and SecretStorage.
async function aiEnv(context: vscode.ExtensionContext): Promise<Record<string, string>> {
  const aiCfg = vscode.workspace.getConfiguration("pyguard");
  const provider = currentProvider();
  // Defaults come from package.json; an emptied setting falls back to ai/client.py's.
  const env: Record<string, string> = { ...process.env } as any;
  const setEnv = (name: string, value: string | undefined) => { if (value) env[name] = value; };
  env["PYGUARD_AI_PROVIDER"] = provider;

  const cloud = CLOUD_PROVIDERS[provider];
  if (cloud) {
    setEnv(cloud.modelEnv, aiCfg.get<string>(cloud.modelSetting));
    try {
      setEnv(cloud.keyEnv, await context.secrets.get(cloud.secret));
    } catch {
      console.error("[PyGuard] could not read the API key");
    }
  } else {
    // An unknown provider also lands here: ai/client.py answers it with a clear error.
    setEnv("PYGUARD_OLLAMA_MODEL", aiCfg.get<string>("ollamaModel"));
    setEnv("PYGUARD_OLLAMA_URL", aiCfg.get<string>("ollamaUrl"));
  }
  return env;
}

// Runs ai_on_save.py with args, input on stdin, and resolves its JSON answer.
function runAiScript(
  context: vscode.ExtensionContext, args: string[], input: string, env: Record<string, string>,
  token?: vscode.CancellationToken
): Promise<any> {
  return new Promise((resolve, reject) => {
    const proc = cp.spawn(getPythonPath(), [path.join(context.extensionPath, "ai_on_save.py"), ...args], {
      cwd: context.extensionPath, env, stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => proc.kill(), AI_KILL_MS);
    token?.onCancellationRequested(() => proc.kill());
    proc.on("error", (err) => { clearTimeout(timer); reject(err); });
    proc.stdout!.on("data", (d: Buffer) => (stdout += d.toString()));
    proc.stderr!.on("data", (d: Buffer) => (stderr += d.toString()));
    proc.stdin!.on("error", () => { /* reported through close */ });
    proc.stdin!.end(input);
    proc.on("close", () => {
      clearTimeout(timer);
      if (token?.isCancellationRequested) return reject(new vscode.CancellationError());
      try {
        resolve(JSON.parse(stdout.trim().split("\n").pop() || ""));
      } catch {
        reject(new Error(stderr.trim().split("\n").pop() || "no answer from ai_on_save.py"));
      }
    });
  });
}

async function fullReport(context: vscode.ExtensionContext, findings: Finding[]) {
  if (!findings.length) {
    vscode.window.showInformationMessage("PyGuard: nothing to report yet. Save a file or scan the workspace first.");
    return;
  }
  const out = path.join(context.globalStorageUri.fsPath, "pyguard_report.html");
  require("fs").mkdirSync(path.dirname(out), { recursive: true });
  try {
    const result = await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: "PyGuard: building the report..." },
      () => runAiScript(context, ["--report", out], JSON.stringify(findings), { ...process.env } as any)
    );
    if (!result.path) throw new Error(result.error || "no report written");
    await vscode.env.openExternal(vscode.Uri.file(path.resolve(context.extensionPath, result.path)));
  } catch (err) {
    vscode.window.showErrorMessage(`PyGuard: could not build the report: ${err instanceof Error ? err.message : err}`);
  }
}

// Proposed file contents for the diff view, keyed by the pyguard-fix: URI.
const _fixDocs = new Map<string, string>();
let _fixCount = 0;
const FIX_PLACEHOLDER = "<redacted secret>";

const FIX_SYMBOL_KINDS = new Set([vscode.SymbolKind?.Function, vscode.SymbolKind?.Method, vscode.SymbolKind?.Constructor]);
const FIX_MAX_LINES = 60;  // a longer function is sent as the finding's lines only

// Smallest function or method around range, from the language's document symbols. A fix often needs the
// lines that built the value (`query = "..." + id` above `db.execute(query)`), not just the finding's line.
export function enclosingFunction(symbols: any[], range: vscode.Range): vscode.Range | undefined {
  let best: vscode.Range | undefined;
  const walk = (list: any[]) => {
    for (const s of list || []) {
      const r: vscode.Range | undefined = s.range ?? s.location?.range;  // DocumentSymbol or SymbolInformation
      if (r && FIX_SYMBOL_KINDS.has(s.kind) && r.contains(range) && (!best || best.contains(r))) best = r;
      walk(s.children);
    }
  };
  walk(symbols);
  return best && best.end.line - best.start.line < FIX_MAX_LINES ? best : undefined;
}

async function suggestFix(context: vscode.ExtensionContext, f: Finding) {
  if (!f.file_path || !f.line) return;
  let doc: vscode.TextDocument;
  try {
    doc = await vscode.workspace.openTextDocument(f.file_path);
  } catch (err) {
    vscode.window.showErrorMessage(`PyGuard: could not open ${f.file_path}: ${err}`);
    return;
  }
  const start = Math.min(f.line - 1, doc.lineCount - 1);
  const end = Math.min(Math.max((f.end_line || f.line) - 1, start), doc.lineCount - 1);
  const findingRange = new vscode.Range(start, 0, end, doc.lineAt(end).text.length);
  const editor = await vscode.window.showTextDocument(doc);
  editor.selection = new vscode.Selection(findingRange.start, findingRange.end);
  editor.revealRange(findingRange, vscode.TextEditorRevealType.InCenterIfOutsideViewport);
  let symbols: any[] = [];
  try {
    symbols = (await vscode.commands.executeCommand<any[]>("vscode.executeDocumentSymbolProvider", doc.uri)) || [];
  } catch { /* no language support for this file: the finding's lines are sent */ }
  const fn = enclosingFunction(symbols, findingRange);
  const range = fn ? new vscode.Range(fn.start.line, 0, fn.end.line, doc.lineAt(fn.end.line).text.length) : findingRange;

  if (!vscode.workspace.getConfiguration("pyguard").get<boolean>("aiEnabled", false)) {
    const pick = await vscode.window.showInformationMessage("PyGuard: AI is off. Pick a model to get fix suggestions.", "Select AI model");
    if (pick) await selectAiModel(context);
    if (!vscode.workspace.getConfiguration("pyguard").get<boolean>("aiEnabled", false)) return;
  }

  const version = doc.version;
  const snippet = doc.getText(range);
  let result: any;
  try {
    const env = await aiEnv(context);
    result = await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: `PyGuard: asking ${aiLabel()} for a fix...`, cancellable: true },
      (_progress, token) => runAiScript(context, ["--fix"], JSON.stringify({
        finding: {
          // line/end_line are the snippet's, so the prompt numbers the lines it shows
          rule_id: f.rule_id, name: f.name, severity: f.severity, description: f.description, line: range.start.line + 1,
          end_line: range.end.line + 1, code: f.code, cwe: f.cwe, file_path: f.file_path, language: f.language,
        },
        snippet,
        issue_line: f.line,
      }), env, token)
    );
  } catch (err) {
    if (!(err instanceof vscode.CancellationError)) {
      vscode.window.showErrorMessage(`PyGuard: fix suggestion failed: ${err instanceof Error ? err.message : err}`);
    }
    return;
  }
  if (result.error || typeof result.fix !== "string") {
    vscode.window.showErrorMessage(`PyGuard: fix suggestion failed: ${result.error || "no fix returned"}`);
    return;
  }

  const fix: string = result.fix;
  const text = doc.getText();
  const fixUri = vscode.Uri.from({ scheme: "pyguard-fix", path: doc.uri.path, query: String(++_fixCount) });
  _fixDocs.set(fixUri.toString(), text.slice(0, doc.offsetAt(range.start)) + fix + text.slice(doc.offsetAt(range.end)));
  await vscode.commands.executeCommand("vscode.diff", doc.uri, fixUri, `${path.basename(doc.fileName)}: PyGuard fix for ${f.rule_id} (Ln ${f.line})`);

  const warning = fix.includes(FIX_PLACEHOLDER) ? ` It contains ${FIX_PLACEHOLDER}; replace it before saving.` : "";
  const choice = await vscode.window.showInformationMessage(`PyGuard: apply the suggested fix for "${f.name}"?${warning}`, "Apply", "Discard");
  _fixDocs.delete(fixUri.toString());
  if (choice !== "Apply") return;
  if (doc.version !== version) {
    vscode.window.showWarningMessage("PyGuard: the file changed since the suggestion. Ask for a new fix.");
    return;
  }
  const edit = new vscode.WorkspaceEdit();
  edit.replace(doc.uri, range, fix);
  if (await vscode.workspace.applyEdit(edit)) await vscode.window.showTextDocument(doc);
}

function runAiExplain(
  findings: Finding[],
  shown: Finding[],
  extensionContext: vscode.ExtensionContext,
  sidebar: PyGuardSidebarProvider
) {
  const aiCfg = vscode.workspace.getConfiguration("pyguard");
  if (!aiCfg.get<boolean>("aiEnabled", false)) return;

  const explainable = findings.filter((f) => f.rule_id !== "PYGERR");
  if (explainable.length === 0) return;

  const generation = _aiGeneration;
  const python = getPythonPath();
  const aiScript = path.join(extensionContext.extensionPath, "ai_on_save.py");
  try { require("fs").accessSync(aiScript); } catch { return; }

  const provider = currentProvider();
  aiEnv(extensionContext).then(spawnAiProcess);

  function spawnAiProcess(env: Record<string, string>) {
    if (generation !== _aiGeneration) return;

    const proc = cp.spawn(python, [aiScript], {
      cwd: extensionContext.extensionPath, env, stdio: ["pipe", "pipe", "pipe"],
    });
    _aiProc = proc;

    const payload = JSON.stringify(explainable.map((f) => ({
      rule_id: f.rule_id, name: f.name, severity: f.severity,
      description: f.description, line: f.line, col: f.col, code: f.code,
      cwe: f.cwe, file_path: f.file_path, language: f.language, end_line: f.end_line,
    })));

    proc.on("error", (err) => console.error("[PyGuard] AI process error:", err));
    proc.stdin!.on("error", (err) => console.error("[PyGuard] AI write error:", err));
    proc.stdin!.write(payload + "\n");
    proc.stdin!.end();

    let stdout = "";
    const aiTimer = setTimeout(() => { proc.kill(); }, AI_KILL_MS);

    proc.stdout!.on("data", (d: Buffer) => (stdout += d.toString()));
    proc.stderr!.on("data", (d: Buffer) => console.error("[PyGuard] AI:", d.toString().trim()));

    proc.on("close", () => {
      clearTimeout(aiTimer);
      if (generation !== _aiGeneration) return;
      _aiProc = null;
      try {
        const result = JSON.parse(stdout.trim());
        if (result.error) { reportAiError(String(result.error)); return; }
        // ai_on_save.py answers in request order, so a result pairs with explainable[i].
        if (!Array.isArray(result.findings) || result.findings.length !== explainable.length) return;
        _aiErrorShown = null;
        const aiById = new Map<string | undefined, Finding["ai"]>();
        explainable.forEach((f, i) => {
          const { ai_risk, ai_fix } = result.findings[i];
          if (ai_risk || ai_fix) aiById.set(f.id, { risk: ai_risk, fix: ai_fix, provider });
        });
        const enriched = shown.map((f) => (aiById.has(f.id) ? { ...f, ai: aiById.get(f.id) } : f));
        sidebar.updateFindings(enriched);
        vscode.window.setStatusBarMessage(
          `$(shield) PyGuard: ${findings.length} + AI`, 5000
        );
      } catch { /* AI failed, findings already shown */ }
    });
  } // end spawnAiProcess
} // end runAiExplain

// ── Activate ───────────────────────────────────────────────────────────────────

export function activate(context: vscode.ExtensionContext) {
  // Sidebar
  const sidebar = new PyGuardSidebarProvider(context.extensionUri);
  context.subscriptions.push(
    vscode.window.registerWebviewViewProvider(
      PyGuardSidebarProvider.viewType,
      sidebar
    )
  );

  // API Key commands
  context.subscriptions.push(
    vscode.commands.registerCommand("pyguard.setApiKey", async () => {
      await setApiKey(context);
    })
  );
  context.subscriptions.push(
    vscode.commands.registerCommand("pyguard.clearApiKey", async () => {
      await clearApiKey(context);
    })
  );
  context.subscriptions.push(
    vscode.commands.registerCommand("pyguard.selectProvider", async () => {
      await selectProvider(context);
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("pyguard.selectAiModel", () => selectAiModel(context))
  );
  sidebar.onSelectAi(() => { vscode.commands.executeCommand("pyguard.selectAiModel"); });
  context.subscriptions.push(
    vscode.commands.registerCommand("pyguard.fullReport", () => fullReport(context, sidebar.findings as Finding[]))
  );
  sidebar.onFullReport(() => { vscode.commands.executeCommand("pyguard.fullReport"); });
  sidebar.onSuggestFix((f) => suggestFix(context, f as Finding));
  context.subscriptions.push(
    vscode.workspace.registerTextDocumentContentProvider("pyguard-fix", {
      provideTextDocumentContent: (uri) => _fixDocs.get(uri.toString()) ?? "",
    })
  );
  sidebar.setAi(aiLabel());
  context.subscriptions.push(
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("pyguard")) sidebar.setAi(aiLabel());
    })
  );

  // Workspace scan, from the command palette or the sidebar button
  context.subscriptions.push(
    vscode.commands.registerCommand("pyguard.scanWorkspace", () => scanWorkspace(context, sidebar))
  );
  sidebar.onScanWorkspace(() => { vscode.commands.executeCommand("pyguard.scanWorkspace"); });

  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider("*", { provideCodeActions }, {
      providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
    })
  );

  // Manual analyze command
  context.subscriptions.push(
    vscode.commands.registerCommand("pyguard.analyze", () => {
      const doc = vscode.window.activeTextEditor?.document;
      if (!doc) {
        vscode.window.showWarningMessage("PyGuard: No active file.");
        return;
      }
      vscode.window.setStatusBarMessage("$(shield) PyGuard: Analyzing...", 3000);
      runAnalysis(doc, context, sidebar);
    })
  );

  // Debounced auto-analyze on save
  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument((doc) => {
      const cfg = vscode.workspace.getConfiguration("pyguard");
      if (!cfg.get<boolean>("analyzeOnSave", true)) return;
      debouncedRun(doc, context, sidebar);
    })
  );

  // Analyze active file on activation
  const active = vscode.window.activeTextEditor?.document;
  if (active) {
    runAnalysis(active, context, sidebar);
  }

  ensureApiKey(context).catch(() => {});
}

export function deactivate() {
  cancelAi();
  killBridge();
  diagnosticCollection.dispose();
}
