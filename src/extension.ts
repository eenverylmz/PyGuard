import * as vscode from "vscode";
import * as cp from "child_process";
import * as path from "path";
import { ensureApiKey, setApiKey, clearApiKey, selectProvider } from "./aiKey";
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
  settle: (error: string | null, findings?: Finding[]) => void;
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
  if (resp.error) {
    _inflight.settle(String(resp.error));
  } else if (resp._tag === _inflight.tag) {
    if (Array.isArray(resp.findings)) _inflight.settle(null, resp.findings);
    else _inflight.settle("the Python bridge sent an unexpected response");
  }
  // Any other tag is the late answer to a request that already gave up.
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
  ai_explanation?: string;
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
  const tag = ++_nextTag;

  const settle = (error: string | null, findings: Finding[] = []) => {
    clearTimeout(timer);
    _inflight = null;
    _busying = false;
    if (error) reportScanFailure(error, sidebar);
    else showFindings(document, source, findings, context, sidebar);

    const next = _queued.entries().next();
    if (!next.done) {
      _queued.delete(next.value[0]);
      runAnalysis(next.value[1], context, sidebar);
    }
  };

  const timer = setTimeout(() => {
    killBridge();  // a stuck analysis would otherwise delay every later scan
    settle(`analysis timed out after ${BRIDGE_TIMEOUT_MS / 1000}s`);
  }, BRIDGE_TIMEOUT_MS);

  _inflight = { tag, settle };

  try {
    const b = getBridge(getPythonPath(), getBridgePath(context));
    b.stdin!.write(JSON.stringify({ source, file_path: document.fileName, language, _tag: tag }) + "\n");
  } catch (e) {
    settle(`could not start the Python bridge (${e instanceof Error ? e.message : e})`);
  }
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

function showFindings(
  document: vscode.TextDocument,
  source: string,
  findings: Finding[],
  context: vscode.ExtensionContext,
  sidebar: PyGuardSidebarProvider
) {
  _failureShown = false;
  cancelAi();
  const lines = source.split("\n");

  const diagnostics = findings.map((f) => {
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

  diagnosticCollection.set(document.uri, diagnostics);
  sidebar.updateFindings(findings);
  sidebar.setStatus("ready");

  if (findings.length > 0) {
    // Async AI — non-blocking
    runAiExplain(findings, context, sidebar);
    vscode.window.setStatusBarMessage(`$(shield) PyGuard: ⚠️ ${findings.length} finding(s)`, 5000);
  } else {
    vscode.window.setStatusBarMessage("$(shield) PyGuard: ✅ Clean", 4000);
  }
}

// ── AI Integration ────────────────────────────────────────────────────────────

// Above the HTTP timeout in ai/ollama_client.py, or a slow local model gets killed mid-answer.
const AI_KILL_MS = 130000;

// The sidebar shows only the latest scan, so a newer scan makes any running AI job pointless.
let _aiGeneration = 0;
let _aiProc: cp.ChildProcess | null = null;

function cancelAi() {
  _aiGeneration++;
  _aiProc?.kill();
  _aiProc = null;
}

function runAiExplain(
  findings: Finding[],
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

  const provider = aiCfg.get<string>("aiProvider", "ollama");

  // Build env — resolve key first if using Gemini
  const env: Record<string, string> = { ...process.env } as any;
  env["PYGUARD_AI_PROVIDER"] = provider;

  if (provider === "ollama") {
    env.PYGUARD_OLLAMA_MODEL = aiCfg.get<string>("ollamaModel", "llama3.2") || "llama3.2";
    env.PYGUARD_OLLAMA_URL = aiCfg.get<string>("ollamaUrl", "http://localhost:11434") || "http://localhost:11434";
    // Spawn immediately for Ollama
    spawnAiProcess();
  } else {
    // Resolve key first, then spawn for Gemini
    Promise.resolve(extensionContext.secrets.get("pyguard.geminiApiKey"))
      .then((key) => {
        if (key) env["GEMINI_API_KEY"] = key;
        env.GEMINI_MODEL = aiCfg.get<string>("geminiModel", "models/gemini-2.5-flash-lite") || "models/gemini-2.5-flash-lite";
        spawnAiProcess();
      })
      .catch(() => { env.GEMINI_MODEL = "models/gemini-2.5-flash-lite"; spawnAiProcess(); });
  }

  function spawnAiProcess() {
    if (generation !== _aiGeneration) return;

    const proc = cp.spawn(python, [aiScript], {
      cwd: extensionContext.extensionPath, env, stdio: ["pipe", "pipe", "pipe"],
    });
    _aiProc = proc;

    const payload = JSON.stringify(explainable.map((f) => ({
      rule_id: f.rule_id, name: f.name, severity: f.severity,
      description: f.description, line: f.line, col: f.col, code: f.code,
      cwe: f.cwe, file_path: f.file_path, language: f.language,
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
        if (result.error || !Array.isArray(result.findings)) return;
        const aiMap = new Map<string, any>();
        for (const e of result.findings) aiMap.set(`${e.rule_id}:${e.line}`, e);
        const enriched = findings.map((f) => {
          const ai = aiMap.get(`${f.rule_id}:${f.line}`);
          if (ai) {
            const parts = [ai.ai_risk, ai.ai_fix].filter(Boolean);
            return { ...f, ai_explanation: parts.join("\n") };
          }
          return f;
        });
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
