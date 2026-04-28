import * as vscode from "vscode";

interface Finding {
  rule_id: string;
  name: string;
  severity: string;
  description: string;
  line: number;
  col?: number;
  code: string;
  cwe?: string;
  file_path?: string;
  language?: string;
}

export class PyGuardSidebarProvider implements vscode.WebviewViewProvider {
  public static readonly viewType = "pyguard.sidebar";

  private _view?: vscode.WebviewView;
  private _findings: Finding[] = [];

  constructor(private readonly _extensionUri: vscode.Uri) {}

  public resolveWebviewView(
    webviewView: vscode.WebviewView,
    _context: vscode.WebviewViewResolveContext,
    _token: vscode.CancellationToken
  ) {
    this._view = webviewView;

    webviewView.webview.options = {
      enableScripts: true,
    };

    webviewView.webview.html = this._getHtml(this._findings);
  }

  public updateFindings(findings: Finding[]) {
    this._findings = findings;
    if (this._view) {
      this._view.webview.html = this._getHtml(findings);
    }
  }

  private _severityColor(severity: string): string {
    switch (severity.toLowerCase()) {
      case "critical": return "#ff4444";
      case "high":     return "#ff8800";
      case "medium":   return "#ffcc00";
      default:         return "#88cc88";
    }
  }

  private _getHtml(findings: Finding[]): string {
    const count = findings.length;

    const items = findings.map((f, i) => {
      const color = this._severityColor(f.severity);
      const cwe = f.cwe ? `<span class="cwe">${f.cwe}</span>` : "";
      const file = f.file_path
        ? f.file_path.split("/").pop() ?? f.file_path
        : "<memory>";
      return `
        <div class="finding">
          <div class="finding-header">
            <span class="badge" style="background:${color}">${f.severity.toUpperCase()}</span>
            <span class="name">${escapeHtml(f.name)}</span>
            ${cwe}
          </div>
          <div class="meta">📄 ${escapeHtml(file)} : line ${f.line}</div>
          <div class="desc">${escapeHtml(f.description)}</div>
          <pre class="code">${escapeHtml(f.code || "")}</pre>
        </div>
      `;
    }).join("");

    const summary = count === 0
      ? `<div class="clean">✅ No vulnerabilities found.</div>`
      : `<div class="summary">⚠️ ${count} finding${count > 1 ? "s" : ""} detected</div>`;

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<style>
  body {
    font-family: var(--vscode-font-family);
    font-size: var(--vscode-font-size);
    color: var(--vscode-foreground);
    background: var(--vscode-sideBar-background);
    padding: 8px;
    margin: 0;
  }
  .header {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-bottom: 10px;
    font-weight: bold;
    font-size: 13px;
    border-bottom: 1px solid var(--vscode-panel-border);
    padding-bottom: 6px;
  }
  .summary {
    color: #ffcc00;
    font-weight: bold;
    margin-bottom: 10px;
    font-size: 12px;
  }
  .clean {
    color: #88cc88;
    font-weight: bold;
    margin: 20px 0;
    text-align: center;
  }
  .finding {
    background: var(--vscode-editor-inactiveSelectionBackground);
    border-left: 3px solid var(--vscode-panel-border);
    border-radius: 4px;
    padding: 8px 10px;
    margin-bottom: 8px;
  }
  .finding-header {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-bottom: 4px;
    flex-wrap: wrap;
  }
  .badge {
    font-size: 10px;
    font-weight: bold;
    padding: 1px 5px;
    border-radius: 3px;
    color: #000;
  }
  .name {
    font-weight: bold;
    font-size: 12px;
  }
  .cwe {
    font-size: 10px;
    color: var(--vscode-descriptionForeground);
    background: var(--vscode-badge-background);
    padding: 1px 4px;
    border-radius: 3px;
  }
  .meta {
    font-size: 11px;
    color: var(--vscode-descriptionForeground);
    margin-bottom: 3px;
  }
  .desc {
    font-size: 11px;
    margin-bottom: 4px;
    line-height: 1.4;
  }
  pre.code {
    background: var(--vscode-textCodeBlock-background);
    padding: 4px 6px;
    border-radius: 3px;
    font-size: 11px;
    margin: 0;
    white-space: pre-wrap;
    word-break: break-all;
    color: var(--vscode-textPreformat-foreground);
  }
  .empty {
    text-align: center;
    color: var(--vscode-descriptionForeground);
    margin-top: 30px;
    font-size: 12px;
  }
</style>
</head>
<body>
  <div class="header">🛡️ PyGuard</div>
  ${count === 0 && findings.length === 0
    ? '<div class="empty">Save a file or run<br><b>PyGuard: Analyze</b><br>to see results.</div>'
    : summary + items
  }
</body>
</html>`;
  }
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
