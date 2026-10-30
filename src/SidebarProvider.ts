import * as vscode from "vscode";
import { randomBytes } from "crypto";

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

type ScanStatus = "scanning" | "ready" | "error";

export class PyGuardSidebarProvider implements vscode.WebviewViewProvider {
  public static readonly viewType = "pyguard.sidebar";

  private _view?: vscode.WebviewView;
  private _findings?: Finding[]; // undefined until the first scan reports
  private _status?: { status: ScanStatus; message?: string };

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
      if (msg.command === "ready") {
        this._replay();
      } else if (msg.command === "openFinding" && msg.file_path && msg.line) {
        vscode.workspace
          .openTextDocument(msg.file_path)
          .then((doc) => vscode.window.showTextDocument(doc))
          .then(
            (editor) => {
              const pos = new vscode.Position(msg.line - 1, msg.col || 0);
              editor.selection = new vscode.Selection(pos, pos);
              editor.revealRange(new vscode.Range(pos, pos));
            },
            (err) => vscode.window.showErrorMessage(`PyGuard: could not open ${msg.file_path}: ${err}`)
          );
      }
    });

    // A hidden view loses its document, so it asks for state again via "ready" when shown.
    webviewView.onDidChangeVisibility(() => {
      if (webviewView.visible) this._replay();
    });
    webviewView.onDidDispose(() => {
      if (this._view === webviewView) this._view = undefined;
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

  public setStatus(status: ScanStatus, message?: string): void {
    this._status = { status, message };
    this._view?.webview.postMessage({ command: "setStatus", status, message });
  }

  private _replay() {
    if (this._findings) this.updateFindings(this._findings);
    if (this._status) this.setStatus(this._status.status, this._status.message);
  }

  private _getShellHtml(): string {
    const nonce = randomBytes(16).toString("base64");
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}';">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style nonce="${nonce}">
  * { box-sizing: border-box; margin: 0; padding: 0; }
  [hidden] { display: none !important; }
  :root {
    --border: var(--vscode-widget-border, var(--vscode-panel-border, transparent));
    --muted: var(--vscode-descriptionForeground);
  }
  body {
    font-family: var(--vscode-font-family);
    font-size: 12px;
    line-height: 16px;
    color: var(--vscode-foreground);
    background: var(--vscode-sideBar-background);
    overflow-x: hidden;
  }
  button, input { font: inherit; color: inherit; }
  button { background: none; border: 0; text-align: left; cursor: pointer; }
  ul { list-style: none; }
  :focus-visible { outline: 1px solid var(--vscode-focusBorder); outline-offset: -1px; }
  .i {
    width: 16px; height: 16px; flex: none;
    fill: none; stroke: currentColor; stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round;
  }
  .sev-critical { --sev: var(--vscode-charts-red); }
  .sev-high { --sev: var(--vscode-charts-orange); }
  .sev-medium { --sev: var(--vscode-charts-yellow); }
  .sev-low { --sev: var(--vscode-charts-green); }

  .head {
    position: sticky; top: 0; z-index: 1;
    padding: 8px 8px 0;
    background: var(--vscode-sideBar-background);
  }
  .title { display: flex; align-items: center; gap: 4px; min-width: 0; }
  h1 { font-size: 13px; line-height: 16px; font-weight: 600; }
  #meta { margin-left: auto; color: var(--muted); font-size: 11px; font-variant-numeric: tabular-nums; white-space: nowrap; }
  #bar { position: relative; height: 2px; margin: 8px -8px 0; overflow: hidden; }
  #bar::after {
    content: ""; position: absolute; inset: 0 60% 0 0;
    background: var(--vscode-progressBar-background);
    opacity: 0;
  }
  #bar.on::after { opacity: 1; animation: slide 1.2s linear infinite; }
  @keyframes slide { from { transform: translateX(-100%); } to { transform: translateX(250%); } }

  #controls { margin-top: 8px; padding-bottom: 8px; }
  .toggles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 4px; }
  .toggle {
    display: grid; justify-items: center; padding: 4px 0;
    border: 1px solid var(--border); border-radius: 2px; min-width: 0;
  }
  .toggle .n { display: flex; align-items: center; gap: 4px; font-size: 13px; font-weight: 600; font-variant-numeric: tabular-nums; }
  .toggle .n .i { color: var(--sev); }
  .toggle .l { font-size: 11px; color: var(--muted); }
  .toggle[aria-pressed="false"]:hover:not(:disabled) { background: var(--vscode-list-hoverBackground); }
  .toggle:disabled { cursor: default; }
  .toggle:disabled .n, .toggle:disabled .i { color: var(--muted); }
  .toggle[aria-pressed="true"] {
    background: var(--vscode-button-background); color: var(--vscode-button-foreground);
    border-color: var(--vscode-button-background);
  }
  .toggle[aria-pressed="true"] .l, .toggle[aria-pressed="true"] .i { color: inherit; }
  .search { position: relative; display: block; margin-top: 8px; }
  .search .i { position: absolute; left: 4px; top: 4px; color: var(--muted); pointer-events: none; }
  input {
    width: 100%; height: 24px; padding: 0 4px 0 24px; border-radius: 2px;
    color: var(--vscode-input-foreground); background: var(--vscode-input-background);
    border: 1px solid var(--vscode-input-border, transparent);
  }
  input::placeholder { color: var(--vscode-input-placeholderForeground); }
  .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }

  .state { padding: 24px 16px; text-align: center; color: var(--muted); }
  .state .i { width: 24px; height: 24px; }
  .state h2 { margin-top: 8px; font-size: 13px; line-height: 16px; font-weight: 600; color: var(--vscode-foreground); }
  .state p { margin-top: 4px; overflow-wrap: anywhere; }
  .state.clean .i { color: var(--vscode-charts-green); }
  .spin { animation: spin 1s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }
  .link {
    margin-top: 8px; padding: 4px 8px; border-radius: 2px; text-align: center;
    color: var(--vscode-button-foreground); background: var(--vscode-button-background);
  }
  .link:hover { background: var(--vscode-button-hoverBackground); }
  .error {
    display: flex; gap: 8px; margin: 0 8px 8px; padding: 8px; border-radius: 2px;
    background: var(--vscode-inputValidation-errorBackground);
    border: 1px solid var(--vscode-inputValidation-errorBorder, var(--vscode-errorForeground));
    color: var(--vscode-inputValidation-errorForeground, var(--vscode-foreground));
    overflow-wrap: anywhere; min-width: 0;
  }
  .error h2 { font-size: 12px; line-height: 16px; font-weight: 600; }

  .file > summary {
    display: flex; align-items: center; gap: 4px; min-height: 24px; padding: 4px 8px;
    cursor: pointer; list-style: none;
    background: var(--vscode-sideBarSectionHeader-background);
    color: var(--vscode-sideBarSectionHeader-foreground, inherit);
  }
  .file > summary::-webkit-details-marker { display: none; }
  .chev { transition: transform 150ms ease-out; }
  .file[open] .chev { transform: rotate(90deg); }
  .file h2 { flex: 1; min-width: 0; font-size: 12px; line-height: 16px; font-weight: 600; overflow-wrap: anywhere; }
  .dir { display: block; font-weight: 400; font-size: 11px; color: var(--muted); }
  .count { font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; }

  .finding { padding: 8px; border-left: 2px solid var(--sev); border-bottom: 1px solid var(--border); min-width: 0; }
  .jump { display: block; width: 100%; min-width: 0; color: inherit; }
  .finding[data-i]:hover { background: var(--vscode-list-hoverBackground); }
  .row { display: flex; align-items: center; gap: 4px; }
  .sevl { font-size: 11px; font-weight: 600; }
  .row .i { color: var(--sev); }
  .ln { margin-left: auto; font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; white-space: nowrap; }
  .name { display: block; margin-top: 4px; font-weight: 600; overflow-wrap: anywhere; }
  .ids { display: block; font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
  .desc { display: block; margin-top: 4px; overflow-wrap: anywhere; }
  pre {
    margin-top: 8px; padding: 4px; border-radius: 2px; font-size: 11px; line-height: 16px;
    font-family: var(--vscode-editor-font-family, monospace);
    white-space: pre-wrap; overflow-wrap: anywhere;
    color: var(--vscode-textPreformat-foreground);
    background: var(--vscode-textCodeBlock-background);
  }
  .ai { margin-top: 8px; padding: 4px 8px; border-left: 2px solid var(--vscode-textLink-foreground); }
  .ai h3 { font-size: 11px; line-height: 16px; font-weight: 600; color: var(--muted); }
  .ai p { white-space: pre-wrap; overflow-wrap: anywhere; }

  @media (prefers-reduced-motion: reduce) {
    .chev { transition: none; }
    .spin { animation: none; }
    #bar.on::after { animation: none; right: 0; }
  }
</style>
</head>
<body>
  <header class="head">
    <div class="title">
      <svg class="i" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.5l5.5 2v4c0 3.5-2.3 5.8-5.5 7-3.2-1.2-5.5-3.5-5.5-7v-4zM5.5 8l2 2 3-3.5"/></svg>
      <h1>PyGuard</h1>
      <span id="meta" role="status"></span>
    </div>
    <div id="controls" hidden>
      <div class="toggles" role="group" aria-label="Filter by severity" id="toggles"></div>
      <label class="search">
        <span class="sr">Search findings</span>
        <svg class="i" viewBox="0 0 16 16" aria-hidden="true"><path d="M7 2.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 1 0 0-9zM10.5 10.5l3 3"/></svg>
        <input id="q" type="search" placeholder="Filter findings" autocomplete="off" spellcheck="false">
      </label>
    </div>
    <div id="bar" aria-hidden="true"></div>
  </header>
  <main id="content"></main>
  <script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    const SEVERITIES = ["critical", "high", "medium", "low"];
    // One 16px grid, one stroke style. The shape repeats severity without relying on colour.
    const ICONS = {
      critical: 'M5.5 1.5h5l4 4v5l-4 4h-5l-4-4v-5zM8 5v3.5M8 11h.01',
      high: 'M8 2l6.5 11.5h-13zM8 6.5v3M8 11.5h.01',
      medium: 'M8 1.5L14.5 8 8 14.5 1.5 8zM8 5.5v3M8 10.5h.01',
      low: 'M8 2a6 6 0 1 0 0 12A6 6 0 1 0 8 2zM8 7.5V11M8 5h.01',
      chevron: 'M6 3.5L10.5 8 6 12.5',
      shield: 'M8 1.5l5.5 2v4c0 3.5-2.3 5.8-5.5 7-3.2-1.2-5.5-3.5-5.5-7v-4zM5.5 8l2 2 3-3.5',
      check: 'M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 1 0 0-13zM5 8.2l2.2 2.2L11 6',
      search: 'M7 2.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 1 0 0-9zM10.5 10.5l3 3',
      spinner: 'M8 2a6 6 0 1 0 6 6',
    };

    const saved = vscode.getState() || {};
    const state = {
      findings: null, status: null, message: '',
      active: new Set(saved.active || []), query: saved.query || '', closed: new Set(saved.closed || []),
    };
    const $ = (id) => document.getElementById(id);
    const content = $('content');
    const q = $('q');
    q.value = state.query;

    function esc(s) {
      return String(s == null ? '' : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
    }
    function icon(name, cls) {
      return '<svg class="i ' + (cls || '') + '" viewBox="0 0 16 16" aria-hidden="true"><path d="' + ICONS[name] + '"/></svg>';
    }
    function sevOf(f) {
      const s = String(f.severity || '').toLowerCase();
      return SEVERITIES.includes(s) ? s : 'low';
    }
    function label(s) { return s.charAt(0).toUpperCase() + s.slice(1); }
    function plural(n) { return n + (n === 1 ? ' finding' : ' findings'); }

    $('toggles').innerHTML = SEVERITIES.map((s) =>
      '<button type="button" class="toggle sev-' + s + '" data-sev="' + s + '" aria-pressed="false">' +
      '<span class="n">' + icon(s) + '<span class="c">0</span></span><span class="l">' + label(s) + '</span></button>'
    ).join('');

    function matches(f, term) {
      if (state.active.size && !state.active.has(sevOf(f))) return false;
      if (!term) return true;
      return [f.name, f.rule_id, f.cwe, f.description, f.code, f.file_path, f.ai_explanation, f.line]
        .some((v) => String(v == null ? '' : v).toLowerCase().includes(term));
    }

    function findingHtml(f) {
      const sev = sevOf(f);
      const ids = [f.rule_id, f.cwe].filter(Boolean).map(esc).join(' &middot; ');
      const inner =
        '<span class="row">' + icon(sev) + '<span class="sevl">' + label(sev) + '</span>' +
          '<span class="ln">Ln ' + esc(f.line) + '</span></span>' +
        '<span class="name">' + esc(f.name) + '</span>' +
        (ids ? '<span class="ids">' + ids + '</span>' : '') +
        '<span class="desc">' + esc(f.description) + '</span>';
      const canOpen = f.file_path && f.file_path !== '<memory>' && f.line;
      return '<li class="finding sev-' + sev + '"' + (canOpen ? ' data-i="' + state.findings.indexOf(f) + '"' : '') + '>' +
        (canOpen ? '<button type="button" class="jump">' + inner + '</button>' : '<div class="jump">' + inner + '</div>') +
        (f.code ? '<pre><code>' + esc(f.code) + '</code></pre>' : '') +
        (f.ai_explanation ? '<section class="ai"><h3>AI explanation</h3><p>' + esc(f.ai_explanation) + '</p></section>' : '') +
      '</li>';
    }

    function groupsHtml(findings) {
      const groups = new Map();
      for (const f of findings) {
        const key = f.file_path || '<memory>';
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(f);
      }
      const rank = (f) => SEVERITIES.indexOf(sevOf(f));
      const worst = (list) => Math.min(...list.map(rank));
      return [...groups.entries()]
        .sort((a, b) => worst(a[1]) - worst(b[1]) || a[0].localeCompare(b[0]))
        .map(([path, list]) => {
          const parts = path.split(/[\\\\/]/);
          const base = parts.pop() || path;
          list.sort((a, b) => rank(a) - rank(b) || a.line - b.line);
          return '<details class="file" data-path="' + esc(path) + '"' + (state.closed.has(path) ? '' : ' open') + '>' +
            '<summary title="' + esc(path) + '">' + icon('chevron', 'chev') +
              '<h2>' + esc(base) + (parts.length ? '<span class="dir">' + esc(parts.join('/')) + '</span>' : '') + '</h2>' +
              '<span class="count">' + list.length + '</span></summary>' +
            '<ul>' + list.map(findingHtml).join('') + '</ul></details>';
        }).join('');
    }

    function stateHtml(iconName, cls, title, body) {
      return '<div class="state ' + cls + '">' + iconName + '<h2>' + esc(title) + '</h2>' + body + '</div>';
    }

    function render() {
      const findings = state.findings || [];
      const scanning = state.status === 'scanning';
      const failed = state.status === 'error';
      const term = state.query.trim().toLowerCase();

      const counts = { critical: 0, high: 0, medium: 0, low: 0 };
      findings.forEach((f) => counts[sevOf(f)]++);
      document.querySelectorAll('.toggle').forEach((b) => {
        const s = b.dataset.sev;
        b.querySelector('.c').textContent = counts[s];
        b.setAttribute('aria-pressed', String(state.active.has(s)));
        b.setAttribute('aria-label', label(s) + ': ' + counts[s]);
        b.disabled = !counts[s] && !state.active.has(s); // stays enabled so a stale filter can be cleared
      });
      $('controls').hidden = !findings.length;
      $('bar').classList.toggle('on', scanning);

      const shown = findings.filter((f) => matches(f, term));
      $('meta').textContent = scanning ? 'Scanning...'
        : failed ? 'Scan failed'
        : state.findings === null ? ''
        : !findings.length ? 'Clean'
        : shown.length === findings.length ? plural(findings.length)
        : shown.length + ' of ' + findings.length;

      // Keep keyboard position across the AI enrichment re-render.
      const focused = document.activeElement && document.activeElement.closest('.finding[data-i]');
      const focusIndex = focused ? focused.dataset.i : null;

      let html = '';
      if (failed) {
        html += '<div class="error" role="alert">' + icon('high') + '<div><h2>Scan failed</h2><p>' +
          esc(state.message || 'PyGuard could not complete the scan.') +
          (findings.length ? ' Results below are from the last completed scan.' : '') + '</p></div></div>';
      }
      if (findings.length) {
        html += shown.length ? groupsHtml(shown)
          : stateHtml(icon('search'), '', 'No findings match', '<p>Change the search or severity filters.</p>' +
            '<button type="button" class="link" id="clear">Clear filters</button>');
      } else if (scanning) {
        html += stateHtml(icon('spinner', 'spin'), '', 'Scanning', '<p>' + esc(state.message || 'Checking the active file.') + '</p>');
      } else if (!failed) {
        html += state.findings === null
          ? stateHtml(icon('shield'), '', 'No scan yet', '<p>Save a file or run PyGuard: Analyze to see results.</p>')
          : stateHtml(icon('check'), 'clean', 'No vulnerabilities found', '<p>The last scan reported 0 findings.</p>');
      }
      content.innerHTML = html;

      if (focusIndex !== null) {
        const again = content.querySelector('.finding[data-i="' + focusIndex + '"] .jump');
        if (again) again.focus();
      }
      vscode.setState({ active: [...state.active], query: state.query, closed: [...state.closed] });
    }

    $('toggles').addEventListener('click', (e) => {
      const b = e.target.closest('.toggle');
      if (!b) return;
      const s = b.dataset.sev;
      if (!state.active.delete(s)) state.active.add(s);
      render();
    });
    q.addEventListener('input', () => { state.query = q.value; render(); });

    content.addEventListener('click', (e) => {
      if (e.target.closest('#clear')) {
        state.active.clear();
        state.query = q.value = '';
        render();
        q.focus();
        return;
      }
      const el = e.target.closest('.finding[data-i]');
      if (!el || (e.detail && String(window.getSelection()))) return; // dragging to copy code is not a jump; keyboard clicks have detail 0
      const f = state.findings[Number(el.dataset.i)];
      vscode.postMessage({ command: 'openFinding', file_path: f.file_path, line: f.line, col: f.col || 0 });
    });
    // toggle does not bubble; capture it to remember collapsed files across renders.
    content.addEventListener('toggle', (e) => {
      const path = e.target.dataset && e.target.dataset.path;
      if (path === undefined) return;
      if (e.target.open) state.closed.delete(path); else state.closed.add(path);
      vscode.setState({ active: [...state.active], query: state.query, closed: [...state.closed] });
    }, true);

    window.addEventListener('message', (event) => {
      const msg = event.data;
      if (msg.command === 'updateFindings') {
        state.findings = Array.isArray(msg.findings) ? msg.findings : [];
        render();
      } else if (msg.command === 'setStatus') {
        state.status = msg.status;
        state.message = msg.message;
        render();
      }
    });

    render();
    vscode.postMessage({ command: 'ready' });
  </script>
</body>
</html>`;
  }
}
