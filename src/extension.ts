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
  // extension klasörünün bir üstü = PyGuard proje kökü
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

  // dil tespiti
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

  const proc = cp.spawn(python, [bridge], {
    cwd: path.dirname(bridge),
  });

  let stdout = "";
  let stderr = "";

  proc.stdin.write(payload + "\n");
  proc.stdin.end();

  proc.stdout.on("data", (d: Buffer) => (stdout += d.toString()));
  proc.stderr.on("data", (d: Buffer) => (stderr += d.toString()));

  proc.on("close", (code) => {
    if (code !== 0 || !stdout.trim()) {
      console.error("[PyGuard] bridge error:", stderr);
      return;
    }

    let findings: Finding[] = [];
    try {
      findings = JSON.parse(stdout.trim());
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

    // ── Sidebar ────────────────────────────────────────────────────────────
    sidebar.updateFindings(findings);

    // ── Status bar bilgisi ─────────────────────────────────────────────────
    if (findings.length === 0) {
      vscode.window.setStatusBarMessage("$(shield) PyGuard: ✅ Clean", 4000);
    } else {
      vscode.window.setStatusBarMessage(
        `$(shield) PyGuard: ⚠️ ${findings.length} finding(s)`,
        5000
      );
    }
  });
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

  // API Key komutları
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

  // Manuel analiz komutu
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

  // Dosya kaydedilince otomatik analiz
  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument((doc) => {
      const cfg = vscode.workspace.getConfiguration("pyguard");
      if (!cfg.get<boolean>("analyzeOnSave", true)) return;
      runAnalysis(doc, context, sidebar);
    })
  );

  // Açık dosyayı hemen analiz et
  const active = vscode.window.activeTextEditor?.document;
  if (active) {
    runAnalysis(active, context, sidebar);
  }

  ensureApiKey(context).catch(() => {});
}

export function deactivate() {
  diagnosticCollection.dispose();
}
