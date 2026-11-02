// Runs the compiled extension against a mocked `vscode`: node ext_harness.js <dist> <repo> [mode] [arg]
// Modes: default (analyze twice, print the log), actions (arg = JSON {languageId, lines, diagnostics}, print the
// offered actions), workspace (arg = JSON list of files, print what reached the sidebar and Problems),
// save (arg = file, one scan with AI, print the sidebar's last list).
const Module = require("module");
const fs = require("fs");
const [dist, repo, mode, arg] = process.argv.slice(2);
const settings = { pythonPath: "/nonexistent/python3", ...JSON.parse(process.env.HARNESS_SETTINGS || "{}") };
const log = [];
const commands = {};
const noop = { dispose() {} };
const sidebarLog = { findings: null, statuses: [] };
const problems = {};
let codeActions;
class Position { constructor(line, character) { Object.assign(this, { line, character }); } }
class Range {
  constructor(a, b, c, d) { Object.assign(this, { start: new Position(a, b), end: new Position(c, d) }); }
}
class Diagnostic { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } }
class CodeAction { constructor(title) { this.title = title; } }
class WorkspaceEdit {
  constructor() { this.edits = []; }
  insert(_uri, at, text) { this.edits.push({ line: at.line, col: at.character, text }); }
  replace(_uri, range, text) {
    this.edits.push({ line: range.start.line, col: range.start.character, end: range.end.character, text });
  }
}
const vscode = {
  Position, Range, Diagnostic, CodeAction, WorkspaceEdit,
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
  CodeActionKind: { QuickFix: "quickfix" },
  EndOfLine: { LF: 1, CRLF: 2 },
  ProgressLocation: { Notification: 15 },
  languages: {
    createDiagnosticCollection: () => ({
      set: (uri, d) => { problems[uri.fsPath ?? uri] = d.length; log.push(`diagnostics ${d.length}`); },
      dispose() {},
    }),
    registerCodeActionsProvider: (_selector, provider) => { codeActions = provider; return noop; },
  },
  workspace: {
    getConfiguration: () => ({ get: (k, d) => (k in settings ? settings[k] : d) }),
    onDidSaveTextDocument: () => noop,
    onDidChangeConfiguration: () => noop,
    registerTextDocumentContentProvider: () => noop,
    findFiles: async () => JSON.parse(arg).map((fsPath) => ({ fsPath })),
    asRelativePath: (uri) => uri.fsPath,
    getWorkspaceFolder: () => ({ uri: { fsPath: process.env.HARNESS_ROOT } }),
    fs: { readFile: async (uri) => fs.readFileSync(uri.fsPath) },
  },
  window: {
    activeTextEditor: undefined,
    setStatusBarMessage: (m) => log.push(`status ${m}`),
    showErrorMessage: (m) => log.push(`error ${m}`),
    showWarningMessage: (m) => log.push(`warning ${m}`),
    showInformationMessage: (m) => log.push(`info ${m}`),
    withProgress: (_options, task) => task({ report() {} }, { isCancellationRequested: false }),
    registerWebviewViewProvider: (_id, provider) => {
      provider.updateFindings = (f) => { sidebarLog.findings = f; };
      provider.setStatus = (status, message) => sidebarLog.statuses.push([status, message]);
      provider.setAi = (label) => { sidebarLog.ai = label; };
      return noop;
    },
  },
  commands: { registerCommand: (n, f) => { commands[n] = f; return noop; } },
};
const load = Module._load;
Module._load = function (request, ...rest) {
  return request === "vscode" ? vscode : load.call(this, request, ...rest);
};
require(dist + "/extension.js").activate({
  extensionPath: repo, extensionUri: {}, subscriptions: [], secrets: { get: async () => undefined },
});
const done = (value) => { console.log(JSON.stringify(value)); process.exit(0); };

if (mode === "actions") {
  const { languageId, lines, diagnostics } = JSON.parse(arg);
  const document = { languageId, uri: "a", eol: vscode.EndOfLine.LF, lineAt: (i) => ({ text: lines[i] }) };
  const context = {
    diagnostics: diagnostics.map(([rule, start, end = start]) =>
      Object.assign(new Diagnostic(new Range(start, 0, end, 1), "", 0), { source: "PyGuard", code: rule })),
  };
  done(codeActions.provideCodeActions(document, null, context).map((a) => ({ title: a.title, edits: a.edit.edits })));
} else if (mode === "workspace") {
  commands["pyguard.scanWorkspace"]().then(() => done({ ...sidebarLog, problems, log }));
} else if (mode === "save") {
  const document = {
    getText: () => fs.readFileSync(arg, "utf8"), fileName: arg, languageId: "python", uri: { fsPath: arg, toString: () => arg },
  };
  vscode.window.activeTextEditor = { document };
  commands["pyguard.analyze"]();
  setTimeout(() => done({ ...sidebarLog, log }), Number(process.env.HARNESS_WAIT_MS || 1500));
} else {
  vscode.window.activeTextEditor = {
    document: { getText: () => "eval(x)\n", fileName: "a.py", languageId: "python", uri: "a.py" },
  };
  commands["pyguard.analyze"]();
  commands["pyguard.analyze"]();
  setTimeout(() => done(log), 500);
}
