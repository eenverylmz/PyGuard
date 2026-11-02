import base64
import hashlib
import html
import itertools
import os
from datetime import datetime

SEVERITIES = ("critical", "high", "medium", "low")
LOW_CONFIDENCE = 0.5

# One 16px grid and one stroke style (set in CSS); the shape carries severity without colour.
ICONS = {
    "critical": '<path d="M5.5 1.5h5l4 4v5l-4 4h-5l-4-4v-5zM8 5v3.5M8 11h.01"/>',
    "high": '<path d="M8 2l6.5 11.5h-13zM8 6.5v3M8 11.5h.01"/>',
    "medium": '<path d="M8 1.5L14.5 8 8 14.5 1.5 8zM8 5.5v3M8 10.5h.01"/>',
    "low": '<path d="M8 2a6 6 0 1 0 0 12A6 6 0 1 0 8 2zM8 7.5V11M8 5h.01"/>',
    "shield": '<path d="M8 1.5l5.5 2v4c0 3.5-2.3 5.8-5.5 7-3.2-1.2-5.5-3.5-5.5-7v-4zM5.5 8l2 2 3-3.5"/>',
    "search": '<path d="M7 2.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 1 0 0-9zM10.5 10.5l3 3"/>',
    "chevron": '<path d="M6 3.5L10.5 8 6 12.5"/>',
    "warn": '<path d="M8 2l6.5 11.5h-13zM8 6.5v3M8 11.5h.01"/>',
    "check": '<path d="M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 1 0 0-13zM5 8.2l2.2 2.2L11 6"/>',
}

CSS = """
:root {
  color-scheme: light dark;
  --bg: #f6f7f9; --surface: #fff; --text: #1c2128; --muted: #57606a; --border: #d4dae1;
  --code: #eff2f5; --accent: #0a5cc2; --on-accent: #fff; --ai: #eef4fc; --ai-border: #a9c6ee;
  --critical: #b3141d; --high: #a84300; --medium: #755600; --low: #256b3b;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f1216; --surface: #161a20; --text: #e6e9ee; --muted: #a3abb7; --border: #2f353e;
    --code: #0f1216; --accent: #79b2ff; --on-accent: #0f1216; --ai: #152130; --ai-border: #2f4a6b;
    --critical: #ff8f85; --high: #ffb066; --medium: #e8c84f; --low: #80d69c;
  }
}
* { box-sizing: border-box; margin: 0; padding: 0; }
[hidden] { display: none !important; }
html { -webkit-text-size-adjust: 100%; }
body {
  background: var(--bg); color: var(--text); font: 14px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  max-width: 1040px; margin: 0 auto; padding: 24px 16px;
}
code, pre, .path, .ids, input { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
ul { list-style: none; }
.i { width: 16px; height: 16px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round; }
.sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

.top { border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 16px; }
.brand { display: flex; align-items: center; gap: 8px; color: var(--accent); }
.brand .i { width: 24px; height: 24px; }
h1 { font-size: 20px; line-height: 1.3; font-weight: 600; color: var(--text); }
.meta { display: flex; flex-wrap: wrap; gap: 4px 24px; margin-top: 8px; font-size: 12px; }
.meta div { display: flex; gap: 8px; min-width: 0; }
.meta dt { color: var(--muted); }
.meta dd { overflow-wrap: anywhere; font-variant-numeric: tabular-nums; }

.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(112px, 1fr)); gap: 8px; margin-bottom: 8px; }
.tile {
  display: grid; grid-template-columns: auto 1fr; align-items: center; gap: 0 8px; padding: 8px 12px; text-align: left;
  background: var(--surface); border: 1px solid var(--border); border-radius: 4px; color: var(--text); font: inherit;
}
.tile .n { font-size: 20px; line-height: 1.3; font-weight: 600; font-variant-numeric: tabular-nums; }
.tile .l { grid-column: 1 / -1; font-size: 12px; color: var(--muted); }
button.tile { cursor: pointer; }
button.tile:hover:not(:disabled) { border-color: var(--text); }
button.tile:disabled { cursor: default; }
button.tile:disabled .n { color: var(--muted); }
button.tile[aria-pressed="true"] { background: var(--text); border-color: var(--text); color: var(--bg); }
button.tile[aria-pressed="true"] .l, button.tile[aria-pressed="true"] .i { color: inherit; }
.critical { --sev: var(--critical); } .high { --sev: var(--high); }
.medium { --sev: var(--medium); } .low { --sev: var(--low); }
.tile .i, .sev { color: var(--sev); }

.toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; margin-bottom: 16px; }
.search { position: relative; flex: 1 1 240px; display: flex; align-items: center; color: var(--muted); }
.search .i { position: absolute; left: 8px; pointer-events: none; }
input[type="search"] {
  width: 100%; height: 32px; padding: 0 8px 0 32px; font-size: 13px; color: var(--text);
  background: var(--surface); border: 1px solid var(--border); border-radius: 4px;
}
input::placeholder { color: var(--muted); opacity: 1; }
.lowconf { display: flex; align-items: center; gap: 8px; min-height: 32px; font-size: 13px; cursor: pointer; }
.lowconf input { width: 16px; height: 16px; margin: 0; accent-color: var(--accent); }
#status { font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums; }

.banner { display: flex; gap: 8px; padding: 8px 12px; margin-bottom: 16px; border: 1px solid var(--border); border-radius: 4px; background: var(--surface); font-size: 13px; overflow-wrap: anywhere; }
.banner .i { color: var(--high); margin-top: 2px; }
.state { padding: 48px 16px; text-align: center; background: var(--surface); border: 1px solid var(--border); border-radius: 4px; }
.state .i { width: 32px; height: 32px; color: var(--muted); }
.state.ok .i { color: var(--low); }
.state h2 { font-size: 16px; line-height: 1.5; font-weight: 600; margin-top: 8px; }
.state p { color: var(--muted); font-size: 13px; }
.state button { margin-top: 12px; padding: 4px 12px; min-height: 32px; font: inherit; font-size: 13px; color: var(--on-accent); background: var(--accent); border: 0; border-radius: 4px; cursor: pointer; }

.file { margin-bottom: 8px; background: var(--surface); border: 1px solid var(--border); border-radius: 4px; }
.file > summary { display: flex; align-items: center; gap: 8px; padding: 8px 12px; cursor: pointer; list-style: none; border-radius: 4px; }
.file > summary::-webkit-details-marker { display: none; }
.file > summary:hover .path { text-decoration: underline; }
.chev { color: var(--muted); transition: transform 150ms ease-out; }
.file[open] .chev { transform: rotate(90deg); }
.path { flex: 1; min-width: 0; font-size: 13px; font-weight: 600; line-height: 1.5; overflow-wrap: anywhere; }
.fcount { font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums; }

.finding { padding: 12px; border-top: 1px solid var(--border); }
.line1 { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 12px; }
.sev { display: inline-flex; align-items: center; gap: 4px; font-size: 12px; font-weight: 600; }
h3 { font-size: 14px; line-height: 1.5; font-weight: 600; min-width: 0; overflow-wrap: anywhere; }
.ids { margin-top: 4px; font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.desc { margin-top: 4px; overflow-wrap: anywhere; }
pre {
  margin-top: 8px; padding: 8px 12px; background: var(--code); border-radius: 4px; font-size: 12px; line-height: 1.5;
  white-space: pre-wrap; overflow-wrap: anywhere;
}
.ai { margin-top: 8px; padding: 8px 12px; background: var(--ai); border: 1px solid var(--ai-border); border-radius: 4px; }
.ai h4 { font-size: 12px; line-height: 1.5; font-weight: 600; }
.ai dl { display: grid; grid-template-columns: 64px minmax(0, 1fr); gap: 4px 8px; margin-top: 4px; font-size: 13px; }
.ai dt { color: var(--muted); }
.ai dd { overflow-wrap: anywhere; min-width: 0; }
.ai dd pre { margin-top: 0; }
.ai.warn { display: flex; gap: 8px; background: var(--surface); border-color: var(--border); font-size: 13px; overflow-wrap: anywhere; }
.ai.warn .i { color: var(--high); margin-top: 2px; }
footer { margin-top: 24px; padding-top: 16px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); }

@media (max-width: 480px) { .ai dl { grid-template-columns: minmax(0, 1fr); } }
@media (prefers-reduced-motion: reduce) { .chev { transition: none; } }
@media print {
  :root {
    --bg: #fff; --surface: #fff; --text: #000; --muted: #444; --border: #bbb; --code: #f2f2f2;
    --ai: #fff; --ai-border: #bbb; --critical: #8f0f16; --high: #843400; --medium: #5c4400; --low: #1c5430;
  }
  body { max-width: none; padding: 0; font-size: 11pt; }
  .toolbar, .chev, .state button { display: none; }
  .file { break-inside: auto; }
  .finding { break-inside: avoid; }
  button.tile[aria-pressed="true"] { background: #fff; color: #000; border-width: 2px; }
}
"""

JS = """
(function () {
  var q = document.getElementById('q');
  if (!q) return;
  var buttons = [].slice.call(document.querySelectorAll('[data-filter]'));
  var groups = [].slice.call(document.querySelectorAll('.file'));
  var items = document.querySelectorAll('.finding');
  var status = document.getElementById('status');
  var empty = document.getElementById('no-results');
  var low = document.getElementById('low');

  function apply() {
    var active = buttons.filter(function (b) { return b.getAttribute('aria-pressed') === 'true'; })
      .map(function (b) { return b.dataset.filter; });
    var term = q.value.trim().toLowerCase();
    var shown = 0;
    groups.forEach(function (g) {
      var path = g.querySelector('.path').textContent.toLowerCase();
      var n = 0;
      [].forEach.call(g.querySelectorAll('.finding'), function (li) {
        var ok = (!active.length || active.indexOf(li.dataset.sev) !== -1) &&
          !(low && low.checked && li.dataset.low) &&
          (!term || path.indexOf(term) !== -1 || li.textContent.toLowerCase().indexOf(term) !== -1);
        li.hidden = !ok;
        if (ok) n++;
      });
      g.hidden = !n;
      g.querySelector('.fcount').textContent = n;
      if (term && n) g.open = true;
      shown += n;
    });
    status.textContent = 'Showing ' + shown + ' of ' + items.length;
    empty.hidden = shown > 0;
  }

  buttons.forEach(function (b) {
    b.addEventListener('click', function () {
      b.setAttribute('aria-pressed', b.getAttribute('aria-pressed') === 'true' ? 'false' : 'true');
      apply();
    });
  });
  q.addEventListener('input', apply);
  if (low) low.addEventListener('change', apply);
  document.getElementById('clear').addEventListener('click', function () {
    q.value = '';
    if (low) low.checked = false;
    buttons.forEach(function (b) { b.setAttribute('aria-pressed', 'false'); });
    apply();
    q.focus();
  });
  window.addEventListener('beforeprint', function () {
    groups.forEach(function (g) { g.open = true; });
  });
})();
"""


def _sha256(text: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")


def _e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _text(value) -> str:
    """AI fields are model output: any type can arrive, including None."""
    return str(value).strip() if value else ""


def _icon(name: str, cls: str = "") -> str:
    return f'<svg class="i {cls}" viewBox="0 0 16 16" aria-hidden="true">{ICONS[name]}</svg>'


def _confidence(v):
    """A float in 0..1, or None when the rule did not set one."""
    c = getattr(v, "confidence", None)
    return c if isinstance(c, (int, float)) and 0 <= c <= 1 else None


def _is_low(v) -> bool:
    conf = _confidence(v)
    return conf is not None and conf < LOW_CONFIDENCE


def _severity(v) -> str:
    s = str(getattr(v, "severity", "") or "").lower()
    return s if s in SEVERITIES else "low"


def _target(paths: list) -> str:
    real = sorted({p for p in paths if p != "<memory>"})
    if not real:
        return "In-memory source"
    try:
        return os.path.commonpath(real) or real[0]
    except ValueError:  # mixed absolute/relative paths or Windows drives
        return f"{len(real)} files"


def _ai_html(ai) -> str:
    if not isinstance(ai, dict):
        return ""
    note = _text(ai.get("notes"))
    if note.startswith("⚠"):
        return f'<div class="ai warn">{_icon("warn")}<span>{_e(note.lstrip("⚠️ "))}</span></div>'

    rows = ""
    for label, key in (("Risk", "risk"), ("Fix", "fix")):
        value = _text(ai.get(key))
        if value:
            rows += f"<dt>{label}</dt><dd>{_e(value)}</dd>"
    example = _text(ai.get("example"))
    if example:
        rows += f"<dt>Example</dt><dd><pre><code>{_e(example)}</code></pre></dd>"
    if note:
        rows += f"<dt>Notes</dt><dd>{_e(note)}</dd>"
    return f'<section class="ai"><h4>AI analysis</h4><dl>{rows}</dl></section>' if rows else ""


def _finding_html(v, ai) -> str:
    sev = _severity(v)
    conf = _confidence(v)
    ids = [
        getattr(v, "rule_id", ""), getattr(v, "cwe", ""), f"line {getattr(v, 'line', '?')}", getattr(v, "language", ""),
        "" if conf is None else f"Confidence {round(conf * 100)}%",
    ]
    ids = " · ".join(_e(x) for x in ids if x)
    code = getattr(v, "code", "")
    low = ' data-low="1"' if _is_low(v) else ""
    return f"""<li class="finding {sev}" data-sev="{sev}"{low}>
<div class="line1"><span class="sev">{_icon(sev)}{sev.capitalize()}</span><h3>{_e(getattr(v, "name", ""))}</h3></div>
<p class="ids">{ids}</p>
<p class="desc">{_e(getattr(v, "description", ""))}</p>
{f"<pre><code>{_e(code)}</code></pre>" if code else ""}
{_ai_html(ai)}
</li>"""


def generate_html_report(findings: list, ai_results: list = None, output_path: str = None) -> str:
    entries = [r for r in ai_results if isinstance(r, dict)] if isinstance(ai_results, list) else []
    ai_map = {r["index"]: r for r in entries if isinstance(r.get("index"), int) and r["index"] > 0}
    # Clients report a failed batch as index 0 with the reason in notes.
    ai_errors = [_text(r.get("notes")).lstrip("⚠️ ") for r in entries if r.get("index") == 0 and r.get("notes")]

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # HTML klasörü oluştur, hep aynı dosya adı — override eder
    output_path = output_path or "html/pyguard_report.html"
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)

    severity_counts = dict.fromkeys(SEVERITIES, 0)
    by_file = {}
    ai_index = itertools.count(1)
    for v in findings:
        severity_counts[_severity(v)] += 1
        # ai index is 1-based over the findings sent to the model, and PYGERR is never sent.
        i = 0 if getattr(v, "rule_id", "") == "PYGERR" else next(ai_index)
        by_file.setdefault(getattr(v, "file_path", None) or "<memory>", []).append((i, v))

    def rank(item):
        return SEVERITIES.index(_severity(item[1]))

    groups = ""
    for path, items in sorted(by_file.items(), key=lambda kv: (min(map(rank, kv[1])), kv[0])):
        rows = "".join(_finding_html(v, ai_map.get(i)) for i, v in sorted(items, key=lambda it: (rank(it), it[0])))
        groups += f"""<details class="file" open>
<summary>{_icon("chevron", "chev")}<h2 class="path">{_e(path)}</h2><span class="fcount">{len(items)}</span></summary>
<ul>{rows}</ul>
</details>
"""

    tiles = "".join(
        f"""<button type="button" class="tile {s}" data-filter="{s}" aria-pressed="false"{"" if severity_counts[s] else " disabled"}>
{_icon(s)}<span class="n">{severity_counts[s]}</span><span class="l">{s.capitalize()}</span></button>"""
        for s in SEVERITIES
    )
    banners = "".join(
        f'<p class="banner" role="status">{_icon("warn")}<span>AI analysis unavailable: {_e(m)}</span></p>'
        for m in dict.fromkeys(ai_errors)
    )

    low_count = sum(map(_is_low, findings))
    low_filter = (
        f'<label class="lowconf"><input type="checkbox" id="low">Hide below 50% confidence ({low_count})</label>'
        if low_count else ""
    )

    if findings:
        body = f"""<section aria-labelledby="summary-h">
<h2 id="summary-h" class="sr">Summary by severity</h2>
<div class="tiles"><div class="tile"><span class="n">{len(findings)}</span><span class="l">Total findings</span></div>{tiles}</div>
</section>
<div class="toolbar">
<label class="search"><span class="sr">Search findings</span>{_icon("search")}<input type="search" id="q" placeholder="Search rule, file, code" autocomplete="off"></label>
{low_filter}
<p id="status" role="status">Showing {len(findings)} of {len(findings)}</p>
</div>
{banners}
<div id="no-results" class="state" hidden>{_icon("search")}<h2>No findings match</h2><p>Change the search or severity filters.</p><button type="button" id="clear">Clear filters</button></div>
{groups}"""
    else:
        body = f"""{banners}<div class="state ok">{_icon("check")}<h2>No vulnerabilities found</h2><p>The scan completed with 0 findings.</p></div>"""

    csp = (
        f"default-src 'none'; script-src '{_sha256(JS)}'; style-src '{_sha256(CSS)}'; "
        "base-uri 'none'; form-action 'none'"
    )

    report = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PyGuard Security Report</title>
<style>{CSS}</style>
</head>
<body>
<header class="top">
<div class="brand">{_icon("shield")}<h1>PyGuard Security Report</h1></div>
<dl class="meta">
<div><dt>Target</dt><dd>{_e(_target(list(by_file)))}</dd></div>
<div><dt>Scanned</dt><dd><time datetime="{timestamp.replace(" ", "T")}">{timestamp}</time></dd></div>
<div><dt>Files</dt><dd>{len(by_file)}</dd></div>
</dl>
</header>
<main>
{body}
</main>
<footer>PyGuard · AST-based Security Analysis · github.com/eenverylmz/PyGuard</footer>
<script>{JS}</script>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(report)

    return output_path
