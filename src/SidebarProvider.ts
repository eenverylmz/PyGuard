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
      localResourceRoots: [this._extensionUri],
    };

    webviewView.webview.html = this._getShellHtml();

    // Handle messages from the webview
    webviewView.webview.onDidReceiveMessage((msg) => {
      if (msg.command === "openFinding" && msg.file_path && msg.line) {
        vscode.workspace.openTextDocument(msg.file_path).then((doc) => {
          vscode.window.showTextDocument(doc).then((editor) => {
            const pos = new vscode.Position(msg.line - 1, msg.col || 0);
            editor.selection = new vscode.Selection(pos, pos);
            editor.revealRange(new vscode.Range(pos, pos));
          });
        });
      }
    });
  }

  public updateFindings(findings: Finding[]) {
    this._findings = findings;
    if (this._view) {
      // Incremental update via postMessage — no full HTML regeneration
      this._view.webview.postMessage({
        command: "updateFindings",
        findings,
      });
    }
  }

  private _getShellHtml(): string {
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
  .summary { color: #ffcc00; font-weight: bold; margin-bottom: 10px; font-size: 12px; }
  .clean { color: #88cc88; font-weight: bold; margin: 20px 0; text-align: center; }
  .empty { text-align: center; color: var(--vscode-descriptionForeground); margin-top: 30px; font-size: 12px; }
  .finding {
    background: var(--vscode-editor-inactiveSelectionBackground);
    border-left: 3px solid var(--vscode-panel-border);
    border-radius: 4px;
    padding: 8px 10px;
    margin-bottom: 8px;
    cursor: pointer;
  }
  .finding:hover { background: var(--vscode-list-hoverBackground); }
  .finding-header { display: flex; align-items: center; gap: 6px; margin-bottom: 4px; flex-wrap: wrap; }
  .badge { font-size: 10px; font-weight: bold; padding: 1px 5px; border-radius: 3px; color: #000; }
  .name { font-weight: bold; font-size: 12px; }
  .cwe { font-size: 10px; color: var(--vscode-descriptionForeground); background: var(--vscode-badge-background); padding: 1px 4px; border-radius: 3px; }
  .meta { font-size: 11px; color: var(--vscode-descriptionForeground); margin-bottom: 3px; }
  .desc { font-size: 11px; margin-bottom: 4px; line-height: 1.4; }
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
  .ai-explain {
    margin-top: 6px;
    padding: 6px 8px;
    border-left: 3px solid #4fc3f7;
    background: var(--vscode-textCodeBlock-background);
    font-size: 11px;
    line-height: 1.5;
    white-space: pre-wrap;
    word-break: break-word;
    color: var(--vscode-textPreformat-foreground);
  }
</style>
</head>
<body>
  <div class="header">🛡️ PyGuard</div>
  <div id="content">
    <div class="empty">Save a file or run<br><b>PyGuard: Analyze</b><br>to see results.</div>
  </div>
  <script>
    const vscode = acquireVsCodeApi();

    function esc(s) {
      return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    }

    function severityColor(sev) {
      switch (sev.toLowerCase()) {
        case "critical": return "#ff4444";
        case "high": return "#ff8800";
        case "medium": return "#ffcc00";
        default: return "#88cc88";
      }
    }

    function renderFindings(findings) {
      const content = document.getElementById("content");
      if (!findings || findings.length === 0) {
        content.innerHTML = '<div class="clean">✅ No vulnerabilities found.</div>';
        return;
      }

      const summary = '<div class="summary">⚠️ ' + findings.length + ' finding' + (findings.length > 1 ? 's' : '') + ' detected</div>';
      let items = '';

      for (let i = 0; i < findings.length; i++) {
        const f = findings[i];
        const color = severityColor(f.severity);
        const cwe = f.cwe ? '<span class="cwe">' + esc(f.cwe) + '</span>' : '';
        const file = f.file_path ? (f.file_path.split('/').pop() || f.file_path) : '&lt;memory&gt;';
        const dataAttrs = f.file_path ? ' data-file="' + esc(f.file_path) + '" data-line="' + f.line + '" data-col="' + (f.col || 0) + '"' : '';

        items += '<div class="finding"' + dataAttrs + '>' +
          '<div class="finding-header">' +
            '<span class="badge" style="background:' + color + '">' + esc(f.severity.toUpperCase()) + '</span>' +
            '<span class="name">' + esc(f.name) + '</span>' + cwe +
          '</div>' +
          '<div class="meta">📄 ' + esc(file) + ' : line ' + f.line + '</div>' +
          '<div class="desc">' + esc(f.description) + '</div>' +
          '<pre class="code">' + esc(f.code || '') + '</pre>' +
          (f.ai_explanation ? '<div class="ai-explain">' + esc(f.ai_explanation) + '</div>' : '') +
        '</div>';
      }

      content.innerHTML = summary + items;

      // Attach click handlers
      document.querySelectorAll('.finding[data-file]').forEach(function(el) {
        el.addEventListener('click', function() {
          vscode.postMessage({
            command: 'openFinding',
            file_path: el.getAttribute('data-file'),
            line: parseInt(el.getAttribute('data-line'), 10),
            col: parseInt(el.getAttribute('data-col'), 10)
          });
        });
      });
    }

    window.addEventListener('message', function(event) {
      const msg = event.data;
      if (msg.command === 'updateFindings') {
        renderFindings(msg.findings);
      }
    });
  </script>
</body>
</html>`;
  }
}
