import * as vscode from "vscode";
import * as cp from "child_process";
import * as path from "path";
import { ensureApiKey, setApiKey, clearApiKey } from "./aiKey";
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
}

function runAnalysis(
  document: vscode.TextDocument,
  context: vscode.ExtensionContext,
  sidebar: PyGuardSidebarProvider
): void {
  const python = getPythonPath();
  const bridge = getBridgePath(context);
  const source = document.getText();

  // Language detection
  const extMap: Record<string, string> = {
    python: "python",
    javascript: "javascript",
    typescript: "javascript",
    java: "java",
    php: "php",
    go: "go",
    rust: "rust",
  };
  const language = extMap[document.languageId] ?? "generic";

  const payload = JSON.stringify({
    source,
    file_path: document.fileName,
    language,
  });

  const b = getBridge(python, bridge);

  let stdout = "";
  let stderr = "";

  const onData = (d: Buffer) => { stdout += d.toString(); };
  const onErr = (d: Buffer) => { stderr += d.toString(); };

  b.process.stdout!.on("data", onData);
  b.process.stderr!.on("data", onErr);

  // Write request and wait for one JSON response line
  const onExit = (code: number) => {
    b.process.stdout!.off("data", onData);
    b.process.stderr!.off("data", onErr);
    b.process.off("close", onExit);
    releaseBridge();

    if (code !== 0 || !stdout.trim()) {
      console.error("[PyGuard] bridge error:", stderr);
      return;
    }

    let findings: Finding[] = [];
    try {
      // Take the last complete JSON line (in case of partial reads)
      const lines = stdout.trim().split("\n");
      const lastLine = lines[lines.length - 1];
      findings = JSON.parse(lastLine);
    } catch (e) {
      console.error("[PyGuard] JSON parse error:", e);
      return;
    }

    // ── Problems pane ──────────────────────────────────────────────────────
    const diagnostics: vscode.Diagnostic[] = findings.map((f) => {
      const line = Math.max(0, (f.line ?? 1) - 1);
      const col = f.col ?? 0;
      const endLine = f.end_line ? f.end_line - 1 : line;
      const endCol = f.end_col ?? col + 1;

      const range = new vscode.Range(line, col, endLine, endCol);
      const msg = f.cwe
        ? `[PyGuard] ${f.name} [${f.cwe}] — ${f.description}`
        : `[PyGuard] ${f.name} — ${f.description}`;

      const diag = new vscode.Diagnostic(
        range,
        msg,
        severityToDiagnostic(f.severity)
      );
      diag.source = "PyGuard";
      diag.code = f.rule_id;
      return diag;
    });

    diagnosticCollection.set(document.uri, diagnostics);

    // ── Sidebar (incremental postMessage) ──────────────────────────────────
    sidebar.updateFindings(findings);

    // ── Status bar ─────────────────────────────────────────────────────────
    if (findings.length === 0) {
      vscode.window.setStatusBarMessage("$(shield) PyGuard: ✅ Clean", 4000);
    } else {
      vscode.window.setStatusBarMessage(
        `$(shield) PyGuard: ⚠️ ${findings.length} finding(s)`,
        5000
      );
    }
  };

  b.process.on("close", onExit);
  b.process.stdin!.write(payload + "\n");
}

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
