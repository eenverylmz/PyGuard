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
  return cfg.get<string>("pythonPath", "python3");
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

interface BridgeProc {
  process: cp.ChildProcess;
  ready: boolean;
}

let _bridge: BridgeProc | null = null;
let _bridgeRefcount = 0;

function getBridge(shell: string, bridge: string): BridgeProc {
  if (_bridge && !_bridge.process.killed) {
    _bridgeRefcount++;
    return _bridge;
  }

  const proc = cp.spawn(shell, [bridge], {
    cwd: path.dirname(bridge),
    stdio: ["pipe", "pipe", "pipe"],
  });

  _bridge = { process: proc, ready: true };
  _bridgeRefcount = 1;

  proc.on("exit", () => {
    _bridge = null;
  });

  proc.on("error", (err) => {
    console.error("[PyGuard] bridge process error:", err);
    _bridge = null;
  });

  return _bridge;
}

function releaseBridge() {
  _bridgeRefcount = Math.max(0, _bridgeRefcount - 1);
  // Keep the process alive for potential reuse; don't kill on zero.
  // It will be cleaned up on extension deactivation.
}

export function killBridge() {
  if (_bridge && !_bridge.process.killed) {
    _bridge.process.stdin?.end();
    _bridge.process.kill();
    _bridge = null;
    _bridgeRefcount = 0;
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

function runAnalysis(
  document: vscode.TextDocument,
  context: vscode.ExtensionContext,
  sidebar: PyGuardSidebarProvider
): void {
  if (_busying) return;
  _busying = true;

  const python = getPythonPath();
  const bridge = getBridgePath(context);
  const source = document.getText();

  const extMap: Record<string, string> = {
    python: "python", javascript: "javascript", typescript: "javascript",
    java: "java", php: "php", go: "go", rust: "rust",
  };
  const language = extMap[document.languageId] ?? "generic";

  const payload = JSON.stringify({ source, file_path: document.fileName, language });
  const b = getBridge(python, bridge);

  let buffer = "";
  let gotResponse = false;

  const onData = (d: Buffer) => {
    if (gotResponse) return;
    buffer += d.toString();
    const nl = buffer.indexOf("\n");
    if (nl === -1) return;
    const line = buffer.slice(0, nl).trim();
    buffer = buffer.slice(nl + 1);
    if (!line) return;
    let resp: any;
    try { resp = JSON.parse(line); } catch { buffer = line + buffer; return; }
    gotResponse = true;
    b.process.stdout!.off("data", onData);
    b.process.stderr!.off("data", onErr);
    releaseBridge();
    const findings: Finding[] = Array.isArray(resp) ? resp : [];
    showFindings(findings);
  };

  const onErr = (d: Buffer) => {
    console.error("[PyGuard] bridge stderr:", d.toString().trim());
  };

  const timer = setTimeout(() => {
    b.process.stdout!.off("data", onData);
    b.process.stderr!.off("data", onErr);
    releaseBridge();
    console.error("[PyGuard] bridge timeout");
    _busying = false;
    showFindings([]);
  }, 15000);

  function showFindings(findings: Finding[]) {
    clearTimeout(timer);

    const diagnostics = findings.map((f) => {
      const ln = Math.max(0, (f.line ?? 1) - 1);
      const diag = new vscode.Diagnostic(
        new vscode.Range(ln, f.col ?? 0, f.end_line ? f.end_line - 1 : ln, f.end_col ?? (f.col ?? 0) + 1),
        f.cwe ? `[PyGuard] ${f.name} [${f.cwe}] — ${f.description}` : `[PyGuard] ${f.name} — ${f.description}`,
        severityToDiagnostic(f.severity)
      );
      diag.source = "PyGuard";
      diag.code = f.rule_id;
      return diag;
    });

    diagnosticCollection.set(document.uri, diagnostics);
    sidebar.updateFindings(findings);

    if (findings.length > 0) {
      // Async AI — non-blocking
      runAiExplain(findings, context, sidebar);
      vscode.window.setStatusBarMessage(`$(shield) PyGuard: ⚠️ ${findings.length} finding(s)`, 5000);
    } else {
      vscode.window.setStatusBarMessage("$(shield) PyGuard: ✅ Clean", 4000);
    }
    _busying = false;
  }

  b.process.stdout!.on("data", onData);
  b.process.stderr!.on("data", onErr);

  try { b.process.stdin!.write(payload + "\n"); }
  catch (e) { console.error("[PyGuard] bridge write error:", e); _busying = false; showFindings([]); }
}

// ── AI Integration ────────────────────────────────────────────────────────────

function runAiExplain(
  findings: Finding[],
  extensionContext: vscode.ExtensionContext,
  sidebar: PyGuardSidebarProvider
) {
  const aiCfg = vscode.workspace.getConfiguration("pyguard");
  if (!aiCfg.get<boolean>("aiEnabled", false)) return;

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
    const proc = cp.spawn(python, [aiScript], {
      cwd: extensionContext.extensionPath, env, stdio: ["pipe", "pipe", "pipe"],
    });

    const payload = JSON.stringify(findings.map((f) => ({
      rule_id: f.rule_id, name: f.name, severity: f.severity,
      description: f.description, line: f.line, col: f.col, code: f.code,
      cwe: f.cwe, file_path: f.file_path, language: f.language,
    })));

    proc.stdin!.write(payload + "\n");
    proc.stdin!.end();

    let stdout = "";
    const aiTimer = setTimeout(() => { proc.kill(); }, 30000);

    proc.stdout!.on("data", (d: Buffer) => (stdout += d.toString()));
    proc.stderr!.on("data", (d: Buffer) => console.error("[PyGuard] AI:", d.toString().trim()));

    proc.on("close", () => {
      clearTimeout(aiTimer);
      try {
        const result = JSON.parse(stdout.trim());
        if (result.error || !result.json) return;
        const report: any[] = JSON.parse(require("fs").readFileSync(result.json, "utf-8"));
        const aiMap = new Map<string, any>();
        for (const e of report) aiMap.set(`${e.rule_id}:${e.line}`, e);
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
  killBridge();
  diagnosticCollection.dispose();
}
