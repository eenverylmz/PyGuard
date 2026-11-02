import * as vscode from "vscode";
import { randomBytes } from "crypto";

interface Finding {
  id?: string;
  rule_id: string;
  name: string;
  severity: string;
  description: string;
  line: number;
  col?: number;
  end_line?: number;
  code: string;
  cwe?: string;
  file_path?: string;
  language?: string;
  confidence?: number | null;
  ai?: unknown; // { risk, fix, provider } from extension.ts; only the webview reads it
}

type ScanStatus = "scanning" | "ready" | "error" | "cancelled";

export class PyGuardSidebarProvider implements vscode.WebviewViewProvider {
  public static readonly viewType = "pyguard.sidebar";

  private _view?: vscode.WebviewView;
  private _findings?: Finding[]; // undefined until the first scan reports
  private _hidden = 0; // findings .pyguard.toml hid from _findings
  private _status?: { status: ScanStatus; message?: string };
  private _onScanWorkspace?: () => void;
  private _onSelectAi?: () => void;
  private _onFullReport?: () => void;
  private _onSuggestFix?: (f: Finding) => void;
  private _ai = "";  // current AI provider · model label, shown under the scan button

  constructor(private readonly _extensionUri: vscode.Uri) {}

  public onSelectAi(cb: () => void): void {
    this._onSelectAi = cb;
  }

  public onFullReport(cb: () => void): void {
    this._onFullReport = cb;
  }

  public onSuggestFix(cb: (f: Finding) => void): void {
    this._onSuggestFix = cb;
  }

  // What the sidebar shows now, AI explanations included; the full report is built from it.
  public get findings(): Finding[] {
    return this._findings || [];
  }

  public setAi(label: string): void {
    this._ai = label;
    this._view?.webview.postMessage({ command: "setAi", label });
  }

  public onScanWorkspace(cb: () => void): void {
    this._onScanWorkspace = cb;
  }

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
      } else if (msg.type === "scanWorkspace") {
        this._onScanWorkspace?.();
      } else if (msg.type === "selectAi") {
        this._onSelectAi?.();
      } else if (msg.type === "fullReport") {
        this._onFullReport?.();
      } else if (msg.command === "suggestFix") {
        const f = this._findings?.find((x) => x.id === msg.id);
        if (f) this._onSuggestFix?.(f);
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

  // The AI re-render omits hidden, so it keeps the scan's count.
  public updateFindings(findings: Finding[], hidden = this._hidden) {
    this._findings = findings;
    this._hidden = hidden;
    if (this._view) {
      // Incremental update via postMessage — no full HTML regeneration
      this._view.webview.postMessage({
        command: "updateFindings",
        findings,
        hidden,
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
    if (this._ai) this.setAi(this._ai);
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
  .title { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; min-width: 0; }
  h1 { font-size: 13px; line-height: 16px; font-weight: 600; }
  #meta { margin-left: auto; max-width: 100%; color: var(--muted); font-size: 11px; font-variant-numeric: tabular-nums; white-space: nowrap; }
  #hidden-note { display: block; text-align: right; overflow: hidden; text-overflow: ellipsis; } /* one line at most */
  #scan {
    flex: 1 0 100%; display: flex; align-items: center; justify-content: center; gap: 4px;
    min-height: 24px; padding: 0 8px; border-radius: 2px; white-space: nowrap;
    color: var(--vscode-button-secondaryForeground, var(--vscode-button-foreground));
    background: var(--vscode-button-secondaryBackground, var(--vscode-button-background));
  }
  #scan:hover { background: var(--vscode-button-secondaryHoverBackground, var(--vscode-button-hoverBackground)); }
  [aria-disabled="true"] { cursor: default; }
  #scan[aria-disabled="true"]:hover { background: var(--vscode-button-secondaryBackground, var(--vscode-button-background)); }
  #ai {
    flex: 1 1 0; display: flex; align-items: center; gap: 4px; min-width: 0;
    min-height: 24px; padding: 0 8px; border-radius: 2px; color: var(--muted);
    border: 1px solid var(--vscode-dropdown-border, var(--vscode-widget-border, transparent));
    background: var(--vscode-dropdown-background, transparent);
  }
  #ai:hover { color: var(--vscode-foreground); }
  #ai-text { flex: 1; min-width: 0; text-align: left; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  #report {
    flex: none; display: flex; align-items: center; gap: 4px; min-height: 24px; padding: 0 8px; border-radius: 2px;
    color: var(--vscode-button-secondaryForeground, var(--vscode-button-foreground));
    background: var(--vscode-button-secondaryBackground, var(--vscode-button-background));
  }
  #report:hover, .fix:hover { background: var(--vscode-button-secondaryHoverBackground, var(--vscode-button-hoverBackground)); }
  #report[aria-disabled="true"] { opacity: .5; }
  #report[aria-disabled="true"]:hover { background: var(--vscode-button-secondaryBackground, var(--vscode-button-background)); }
  .actions { display: flex; justify-content: flex-end; margin-top: 8px; }
  .fix {
    display: inline-flex; align-items: center; gap: 4px; min-height: 24px; padding: 0 8px; border-radius: 2px;
    color: var(--vscode-button-secondaryForeground, var(--vscode-button-foreground));
    background: var(--vscode-button-secondaryBackground, var(--vscode-button-background));
  }
  #report:focus-visible, .fix:focus-visible, #ai:focus-visible, #scan:focus-visible, .link:focus-visible, .toggle:focus-visible { outline-offset: 1px; }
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
  .lowconf { display: flex; align-items: center; gap: 4px; margin-top: 8px; min-height: 24px; cursor: pointer; }
  .lowconf input { flex: none; width: 16px; height: 16px; margin: 0; accent-color: var(--vscode-button-background); }
  .vscode-dark .lowconf input, .vscode-high-contrast:not(.vscode-high-contrast-light) .lowconf input { color-scheme: dark; }
  .search input {
    width: 100%; height: 24px; padding: 0 4px 0 24px; border-radius: 2px;
    color: var(--vscode-input-foreground); background: var(--vscode-input-background);
    border: 1px solid var(--vscode-input-border, transparent);
  }
  .search input::placeholder { color: var(--vscode-input-placeholderForeground); }
  .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }

  .state { padding: 24px 16px; text-align: center; color: var(--muted); }
  .state > .i { width: 24px; height: 24px; }
  .state h2 { margin-top: 8px; font-size: 13px; line-height: 16px; font-weight: 600; color: var(--vscode-foreground); }
  .state p { margin-top: 4px; overflow-wrap: anywhere; }
  .state.clean > .i { color: var(--vscode-charts-green); }
  .spin { animation: spin 1s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }
  .link {
    display: inline-flex; align-items: center; gap: 4px; min-height: 24px;
    margin-top: 8px; padding: 4px 8px; border-radius: 2px; text-align: center;
    color: var(--vscode-button-foreground); background: var(--vscode-button-background);
  }
  .link:hover { background: var(--vscode-button-hoverBackground); }
  .link .i { width: 16px; height: 16px; color: inherit; }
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
  .finding[data-id]:hover { background: var(--vscode-list-hoverBackground); }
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
  .ai .via { font-size: 11px; color: var(--muted); }
  .more { display: block; width: 100%; min-height: 24px; padding: 4px 8px; text-align: center; color: var(--vscode-textLink-foreground); }
  .more:hover { background: var(--vscode-list-hoverBackground); }

  @media (max-height: 420px) { .head { position: static; } } /* a sticky header would fill a short panel */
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
      <span id="meta" role="status"><span id="meta-text"></span><span id="meta-sep" class="sr"></span><span id="hidden-note"></span></span>
      <button type="button" id="scan"></button>
      <button type="button" id="ai" title="Select AI model"><span class="sr">Select AI model: </span><span id="ai-text">AI off</span></button>
      <button type="button" id="report" aria-disabled="true" title="Open an HTML report of these findings in the browser"></button>
    </div>
    <div id="controls" hidden>
      <div class="toggles" role="group" aria-label="Filter by severity" id="toggles"></div>
      <label class="search">
        <span class="sr">Search findings</span>
        <svg class="i" viewBox="0 0 16 16" aria-hidden="true"><path d="M7 2.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 1 0 0-9zM10.5 10.5l3 3"/></svg>
        <input id="q" type="search" placeholder="Filter findings" autocomplete="off" spellcheck="false">
      </label>
      <label class="lowconf" id="low-row"><input id="low" type="checkbox"><span id="low-text"></span></label>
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
      scan: 'M2 5V2.5h3M11 2.5h3V5M14 11v2.5h-3M5 13.5H2V11M4.5 8h7',
      report: 'M4 1.5h5.5l3 3v10h-8.5zM9.5 1.5v3h3M6 8h4.5M6 10.5h4.5',
      wand: 'M2.5 13.5l7-7M8 4.5l1.5-1.5M11.5 1.5v2M10.5 2.5h2M13.5 6v2M12.5 7h2M4.5 2v2M3.5 3h2',
      chip: 'M4.5 4.5h7v7h-7zM6.5 2v2.5M9.5 2v2.5M6.5 11.5V14M9.5 11.5V14M2 6.5h2.5M2 9.5h2.5M11.5 6.5H14M11.5 9.5H14',
    };
    const FILE_CAP = 50; // rendered per file until "Show more"; search and counts always cover everything
    const LOW_CONFIDENCE = 0.5;

    const saved = vscode.getState() || {};
    const state = {
      findings: null, hidden: 0, status: null, message: '',
      active: new Set(saved.active || []), query: saved.query || '', closed: new Set(saved.closed || []),
      hideLow: !!saved.hideLow, byId: new Map(), limits: new Map(),
    };
    const $ = (id) => document.getElementById(id);
    const content = $('content');
    const q = $('q');
    q.value = state.query;
    $('low').checked = state.hideLow;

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
    function confidence(f) {
      return typeof f.confidence === 'number' && f.confidence >= 0 && f.confidence <= 1 ? f.confidence : null;
    }
    function isLow(f) { const c = confidence(f); return c !== null && c < LOW_CONFIDENCE; }
    // Model output, so any field can be missing or non-string.
    function aiFields(f, keys) {
      return f.ai ? keys.map((k) => f.ai[k]).filter((v) => typeof v === 'string' && v) : [];
    }
    function aiText(f) { return aiFields(f, ['risk', 'fix']).join('\\n'); }
    function aiSource(f) { return aiFields(f, ['provider', 'model']).join(' \u00b7 '); }
    // Rewriting the same text would still churn the live region.
    function setText(el, text) { if (el.textContent !== text) el.textContent = text; }
    function saveState() {
      vscode.setState({ active: [...state.active], query: state.query, closed: [...state.closed], hideLow: state.hideLow });
    }
    function setFindings(list) {
      list.forEach((f, i) => { if (f.id == null) f.id = '#' + i; });
      state.findings = list;
      state.byId = new Map(list.map((f) => [String(f.id), f]));
    }
    function scanWorkspace() {
      if (state.status === 'scanning') return;
      $('scan').focus(); // the empty-state button disappears when the scan starts
      vscode.postMessage({ type: 'scanWorkspace' });
    }
    const scanButton = '<button type="button" class="link" id="scan-empty">' + icon('scan') + ' Scan workspace</button>';

    $('toggles').innerHTML = SEVERITIES.map((s) =>
      '<button type="button" class="toggle sev-' + s + '" data-sev="' + s + '" aria-pressed="false">' +
      '<span class="n">' + icon(s) + '<span class="c">0</span></span><span class="l">' + label(s) + '</span></button>'
    ).join('');

    function matches(f, term) {
      if (state.active.size && !state.active.has(sevOf(f))) return false;
      if (state.hideLow && isLow(f)) return false;
      if (!term) return true;
      return [f.name, f.rule_id, f.cwe, f.description, f.code, f.file_path, aiText(f), f.line]
        .some((v) => String(v == null ? '' : v).toLowerCase().includes(term));
    }

    function findingHtml(f) {
      const sev = sevOf(f);
      const c = confidence(f);
      const ids = [f.rule_id, f.cwe, c === null ? '' : 'Confidence ' + Math.round(c * 100) + '%']
        .filter(Boolean).map(esc).join(' &middot; ');
      const explanation = aiText(f);
      const source = aiSource(f);
      const inner =
        '<span class="row">' + icon(sev) + '<span class="sevl">' + label(sev) + '</span>' +
          '<span class="ln">Ln ' + esc(f.line) + '</span></span>' +
        '<span class="name">' + esc(f.name) + '</span>' +
        (ids ? '<span class="ids">' + ids + '</span>' : '') +
        '<span class="desc">' + esc(f.description) + '</span>';
      const canOpen = f.file_path && f.file_path !== '<memory>' && f.line;
      return '<li class="finding sev-' + sev + '"' + (canOpen ? ' data-id="' + esc(f.id) + '"' : '') + '>' +
        (canOpen ? '<button type="button" class="jump">' + inner + '</button>' : '<div class="jump">' + inner + '</div>') +
        (f.code ? '<pre><code>' + esc(f.code) + '</code></pre>' : '') +
        (explanation ? '<section class="ai"><h3>AI explanation</h3>' +
          (source ? '<p class="via">' + esc(source) + '</p>' : '') + '<p>' + esc(explanation) + '</p></section>' : '') +
        (canOpen && f.rule_id !== 'PYGERR' ? '<div class="actions"><button type="button" class="fix" data-id="' + esc(f.id) + '"' +
          ' aria-label="Suggest fix for ' + esc(f.name) + ', line ' + esc(f.line) + '">' + icon('wand') + ' Suggest fix</button></div>' : '') +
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
          const limit = state.limits.get(path) || FILE_CAP;
          const hiddenCount = list.length - limit;
          return '<details class="file" data-path="' + esc(path) + '"' + (state.closed.has(path) ? '' : ' open') + '>' +
            '<summary title="' + esc(path) + '">' + icon('chevron', 'chev') +
              '<h2>' + esc(base) + (parts.length ? '<span class="dir">' + esc(parts.join('/')) + '</span>' : '') + '</h2>' +
              '<span class="count">' + list.length + '</span></summary>' +
            '<ul>' + list.slice(0, limit).map(findingHtml).join('') +
            (hiddenCount > 0 ? '<li><button type="button" class="more" data-path="' + esc(path) + '">Show ' +
              Math.min(FILE_CAP, hiddenCount) + ' more (' + hiddenCount + ' hidden)</button></li>' : '') +
            '</ul></details>';
        }).join('');
    }

    function stateHtml(iconName, cls, title, body) {
      return '<div class="state ' + cls + '">' + iconName + '<h2>' + esc(title) + '</h2>' + body + '</div>';
    }

    let lastHtml = null;
    function render() {
      const findings = state.findings || [];
      const scanning = state.status === 'scanning';
      const failed = state.status === 'error';
      const cancelled = state.status === 'cancelled';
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
      const lowCount = findings.filter(isLow).length;
      $('low-row').hidden = !lowCount;
      $('low-text').textContent = 'Hide below 50% confidence (' + lowCount + ')';
      const report = $('report');
      if (report.getAttribute('aria-disabled') !== String(!findings.length)) report.setAttribute('aria-disabled', String(!findings.length));
      const scan = $('scan');
      if (scan.getAttribute('aria-disabled') !== String(scanning)) {
        scan.innerHTML = scanning ? icon('spinner', 'spin') + ' Scanning...' : icon('scan') + ' Scan workspace';
        scan.setAttribute('aria-disabled', String(scanning)); // not disabled: that would drop keyboard focus mid-scan
      }
      $('meta').classList.toggle('sr', scanning); // the button says it; the live region still announces
      $('bar').classList.toggle('on', scanning);

      const shown = findings.filter((f) => matches(f, term));
      setText($('meta-text'), scanning ? 'Scanning...'
        : failed ? 'Scan failed'
        : cancelled ? 'Scan cancelled'
        : state.findings === null ? ''
        : !findings.length ? 'Clean'
        : shown.length === findings.length ? plural(findings.length)
        : shown.length + ' of ' + findings.length);
      setText($('meta-sep'), state.hidden > 0 ? ', ' : ''); // screen readers otherwise run the two together
      setText($('hidden-note'), state.hidden > 0 ? state.hidden + ' hidden by .pyguard.toml' : '');

      // Keep keyboard position across the AI enrichment re-render.
      const focused = document.activeElement && document.activeElement.closest('.finding[data-id]');
      const focusId = focused ? focused.dataset.id : null;

      let html = '';
      if (cancelled) {
        html += '<div class="error" role="status">' + icon('high') + '<div><h2>Scan cancelled</h2><p>' +
          esc(state.message || 'The scan did not finish.') +
          (findings.length ? ' Files not reached keep their last results.' : '') + '</p></div></div>';
      } else if (failed) {
        html += '<div class="error" role="alert">' + icon('high') + '<div><h2>Scan failed</h2><p>' +
          esc(state.message || 'PyGuard could not complete the scan.') +
          (findings.length ? ' Results below are from the last completed scan.' : '') + '</p></div></div>';
      }
      if (findings.length) {
        html += shown.length ? groupsHtml(shown)
          : stateHtml(icon('search'), '', 'No findings match', '<p>Change the search or severity filters.</p>' +
            '<button type="button" class="link" id="clear">Clear filters</button>');
      } else if (scanning) {
        html += stateHtml(icon('spinner', 'spin'), '', 'Scanning', '<p>' + esc(state.message || 'Checking files.') + '</p>');
      } else if (!failed && !cancelled) {
        html += state.findings === null
          ? stateHtml(icon('shield'), '', 'No scan yet', '<p>Save a file or scan the whole workspace.</p>' + scanButton)
          : stateHtml(icon('check'), 'clean', 'No vulnerabilities found', '<p>The last scan reported 0 findings.</p>' + scanButton);
      }
      // Status updates can be frequent during a workspace scan; identical markup must not rebuild the DOM.
      if (html !== lastHtml) {
        lastHtml = html;
        content.innerHTML = html;
        if (focusId !== null) {
          const again = content.querySelector('.finding[data-id="' + CSS.escape(focusId) + '"] .jump');
          if (again) again.focus();
        }
      }
      saveState();
    }

    $('toggles').addEventListener('click', (e) => {
      const b = e.target.closest('.toggle');
      if (!b) return;
      const s = b.dataset.sev;
      if (!state.active.delete(s)) state.active.add(s);
      render();
    });
    q.addEventListener('input', () => { state.query = q.value; render(); });
    $('low').addEventListener('change', () => { state.hideLow = $('low').checked; render(); });
    $('scan').addEventListener('click', scanWorkspace);
    $('ai').insertAdjacentHTML('afterbegin', icon('chip'));
    $('ai').insertAdjacentHTML('beforeend', icon('chevron'));
    $('ai').addEventListener('click', () => vscode.postMessage({ type: 'selectAi' }));
    $('report').innerHTML = icon('report') + ' Full report';
    $('report').addEventListener('click', () => {
      if ($('report').getAttribute('aria-disabled') !== 'true') vscode.postMessage({ type: 'fullReport' });
    });

    content.addEventListener('click', (e) => {
      if (e.target.closest('#clear')) {
        state.active.clear();
        state.query = q.value = '';
        state.hideLow = $('low').checked = false;
        render();
        q.focus();
        return;
      }
      if (e.target.closest('#scan-empty')) { scanWorkspace(); return; }
      const fix = e.target.closest('.fix');
      if (fix) { vscode.postMessage({ command: 'suggestFix', id: fix.dataset.id }); return; }
      const more = e.target.closest('.more');
      if (more) {
        const path = more.dataset.path;
        const limit = state.limits.get(path) || FILE_CAP;
        state.limits.set(path, limit + FILE_CAP);
        render();
        const group = [...content.querySelectorAll('.file')].find((d) => d.dataset.path === path);
        const next = group && group.querySelectorAll('ul > li')[limit];
        const target = next && next.querySelector('button');
        if (target) target.focus();
        return;
      }
      const el = e.target.closest('.finding[data-id]');
      if (!el || (e.detail && String(window.getSelection()))) return; // dragging to copy code is not a jump; keyboard clicks have detail 0
      const f = state.byId.get(el.dataset.id);
      vscode.postMessage({ command: 'openFinding', file_path: f.file_path, line: f.line, col: f.col || 0 });
    });
    // toggle does not bubble; capture it to remember collapsed files across renders.
    content.addEventListener('toggle', (e) => {
      const path = e.target.dataset && e.target.dataset.path;
      if (path === undefined || e.target.open !== state.closed.has(path)) return; // render-time toggle events change nothing
      if (e.target.open) state.closed.delete(path); else state.closed.add(path);
      saveState();
    }, true);

    window.addEventListener('message', (event) => {
      const msg = event.data;
      if (msg.command === 'updateFindings') {
        setFindings(Array.isArray(msg.findings) ? msg.findings : []);
        state.hidden = Number(msg.hidden) || 0;
        render();
      } else if (msg.command === 'setAi') {
        $('ai-text').textContent = String(msg.label || '');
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
