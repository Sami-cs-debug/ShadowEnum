"""Self-contained HTML report writer for ShadowEnum Analyzer.

The generated document is one static file: inline CSS only, no
JavaScript, no external links, images, or fonts, and a strict
Content-Security-Policy meta tag.  Every scanned value is passed through
``html.escape`` before interpolation.  CVE matches are reported as
"potentially affected" only, never as confirmed vulnerable.
"""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from shadowenum.analyzer.attack_mapping import identifier_url
from shadowenum.guidance import html_block, show_attacker
from shadowenum.models import SEVERITY_ORDER, ScanResult, Severity

LEGAL_NOTICE = (
    "Authorized use only: this report may be produced solely for systems "
    "you own or have explicit written permission to test. CVE entries are "
    "offline intelligence matches; a listed host is potentially affected, "
    "not confirmed vulnerable."
)

_CSS = """
:root {
  color-scheme: light dark;
  --bg: #ffffff;
  --fg: #1b1b1b;
  --muted: #5c5c5c;
  --border: #d4d4d4;
  --card: #f5f5f5;
  --thead: #ebebeb;
  --code: #ececec;
  --accent: #0b5fff;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #151515;
    --fg: #e9e9e9;
    --muted: #a3a3a3;
    --border: #3d3d3d;
    --card: #1e1e1e;
    --thead: #282828;
    --code: #2b2b2b;
    --accent: #7aa7ff;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 1.5rem;
  background: var(--bg);
  color: var(--fg);
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.45;
}
main { max-width: 1150px; margin: 0 auto; }
h1 { font-size: 1.5rem; margin: 0 0 0.25rem; }
h2 { font-size: 1.15rem; margin: 2rem 0 0.5rem; padding-bottom: 0.25rem; border-bottom: 1px solid var(--border); }
h3 { font-size: 1rem; margin: 1.2rem 0 0.4rem; }
h4 { font-size: 0.98rem; margin: 0 0 0.3rem; }
h5 { font-size: 0.92rem; margin: 0.7rem 0 0.2rem; }
.guidance { margin-top: 0.4rem; font-size: 0.88rem; }
.guidance p { margin: 0.2rem 0; }
ol.kill-chain { margin: 0.2rem 0; padding-left: 1.4rem; font-size: 0.88rem; list-style: decimal; }
ol.kill-chain > li { margin: 0.15rem 0; }
.guidance details {
  display: inline-block;
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 0.1rem 0.5rem;
  background: var(--card);
}
.guidance details[open] { display: block; }
.guidance summary {
  cursor: pointer;
  font-weight: 600;
  color: var(--accent);
  list-style: none;
}
.guidance summary::-webkit-details-marker { display: none; }
.guidance summary::before { content: "\25B8\00A0"; }
.guidance details[open] summary::before { content: "\25BE\00A0"; }
.guidance details p { margin: 0.3rem 0 0.1rem; }
ul.tight { margin: 0.2rem 0; padding-left: 1.4rem; font-size: 0.88rem; }
.meta { color: var(--muted); font-size: 0.88rem; margin: 0.2rem 0; }
.notice {
  border-left: 4px solid var(--accent);
  background: var(--card);
  padding: 0.7rem 1rem;
  margin: 1rem 0;
  font-size: 0.9rem;
}
.cards {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 0.6rem;
  margin: 0.8rem 0;
}
.card {
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--card);
  padding: 0.6rem 0.8rem;
}
.card .num { display: block; font-size: 1.5rem; font-weight: 700; }
.card .lbl { font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
table { border-collapse: collapse; width: 100%; margin: 0.4rem 0 1rem; font-size: 0.87rem; }
th, td { border: 1px solid var(--border); padding: 0.35rem 0.55rem; text-align: left; vertical-align: top; }
th { background: var(--thead); }
td.num { text-align: right; }
.badge {
  display: inline-block;
  padding: 0.08rem 0.55rem;
  border-radius: 999px;
  font-size: 0.76rem;
  font-weight: 600;
  color: #ffffff;
  white-space: nowrap;
}
.sev-critical, .pri-P1 { background: #991b1b; }
.sev-high, .pri-P2 { background: #c2410c; }
.sev-medium, .pri-P3 { background: #a16207; }
.sev-low, .pri-P4 { background: #1d4ed8; }
.sev-info { background: #475569; }
.finding {
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--card);
  padding: 0.7rem 0.9rem;
  margin: 0.6rem 0;
}
.finding p { margin: 0.3rem 0; font-size: 0.9rem; }
ul.tight { margin: 0.2rem 0; padding-left: 1.2rem; font-size: 0.88rem; }
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  background: var(--code);
  padding: 0.08rem 0.3rem;
  border-radius: 4px;
  font-size: 0.85em;
  word-break: break-all;
}
footer {
  margin-top: 2.5rem;
  padding-top: 0.75rem;
  border-top: 1px solid var(--border);
  color: var(--muted);
  font-size: 0.8rem;
}
"""


def _field(obj: Any, name: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _esc(value: Any) -> str:
    """Escape every scanned value with html.escape before interpolation."""
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return html.escape(str(value), quote=True)


def _esc_list(values: Any) -> str:
    if values is None:
        return "—"
    if isinstance(values, (list, tuple, set)):
        if not values:
            return "—"
        return ", ".join(_esc(v) for v in values)
    return _esc(values)


def _attack_id_html(value: Any) -> str:
    """Render one ATT&CK/CWE ID, linking only when the ID passes strict validation."""
    text = str(value)
    url = identifier_url(text)
    escaped = _esc(text)
    if url is None:
        return escaped
    return '<a href="' + _esc(url) + '" rel="noopener noreferrer">' + escaped + "</a>"


def _attack_ids_html(values: Any) -> str:
    if values is None:
        return "—"
    if isinstance(values, (list, tuple, set)):
        if not values:
            return "—"
        return ", ".join(_attack_id_html(v) for v in values)
    return _attack_id_html(values)


def _enum_value(value: Any) -> Any:
    return getattr(value, "value", value)


def _sev_key(value: Any) -> str:
    return str(_enum_value(value))


def _ordered_severities() -> list[Severity]:
    return sorted(SEVERITY_ORDER, key=lambda s: SEVERITY_ORDER[s])


def _fmt_float(value: Any, spec: str) -> str:
    if value is None or isinstance(value, bool):
        return "—"
    try:
        return format(float(value), spec)
    except (TypeError, ValueError):
        return _esc(value)


def render_html(result: ScanResult) -> str:
    """Render a ScanResult as one self-contained, escaped HTML document."""
    hosts = list(_field(result, "hosts", []) or [])
    services = [(h, s) for h in hosts for s in (_field(h, "services", []) or [])]
    findings = [(h, f) for h in hosts for f in (_field(h, "findings", []) or [])]
    cves = [(h, c) for h in hosts for c in (_field(h, "cves", []) or [])]

    sev_counts: dict[str, int] = {}
    for _h, f in findings:
        key = _sev_key(_field(f, "severity"))
        sev_counts[key] = sev_counts.get(key, 0) + 1

    parts: list[str] = []
    a = parts.append

    a("<!DOCTYPE html>")
    a('<html lang="en">')
    a("<head>")
    a('<meta charset="utf-8">')
    a('<meta name="viewport" content="width=device-width, initial-scale=1">')
    a('<meta http-equiv="Content-Security-Policy" '
      'content="default-src \'none\'; style-src \'unsafe-inline\'">')
    a("<title>" + _esc("ShadowEnum Analyzer Report - " + str(_field(result, "target", ""))) + "</title>")
    a("<style>" + _CSS + "</style>")
    a("</head>")
    a("<body>")
    a("<main>")

    a("<header>")
    a("<h1>ShadowEnum Analyzer Report</h1>")
    a('<p class="meta">Target: <code>' + _esc(_field(result, "target")) + "</code>"
      + " | Preset: " + _esc(_field(result, "preset"))
      + " | Started: " + _esc(_field(result, "started_at"))
      + " | Finished: " + _esc(_field(result, "finished_at"))
      + " | Tool: " + _esc(_field(result, "tool_version"))
      + " | Schema: " + _esc(_field(result, "schema_version")) + "</p>")
    a("</header>")
    a('<div class="notice"><strong>Legal notice:</strong> ' + _esc(LEGAL_NOTICE) + "</div>")

    cards = [
        ("Hosts", len(hosts)),
        ("Open ports", len(services)),
        ("Findings", len(findings)),
        ("Potentially affected CVEs", len(cves)),
        ("Skipped targets", len(_field(result, "skipped_targets", []) or [])),
    ]
    a('<section id="summary">')
    a("<h2>Summary</h2>")
    a('<div class="cards">')
    for label, num in cards:
        a('<div class="card"><span class="num">' + str(num) + '</span>'
          '<span class="lbl">' + _esc(label) + "</span></div>")
    a("</div>")
    a("<h3>Severity counts</h3>")
    a("<table><thead><tr><th>Severity</th><th>Findings</th></tr></thead><tbody>")
    for sev in _ordered_severities():
        count = sev_counts.get(sev.value, 0)
        a('<tr><td><span class="badge sev-' + sev.value + '">' + _esc(sev.value) + "</span></td>"
          '<td class="num">' + str(count) + "</td></tr>")
    a("</tbody></table>")
    a("</section>")

    a('<section id="hosts">')
    a("<h2>Hosts</h2>")
    a("<table><thead><tr><th>Subdomain</th><th>IPs</th><th>CNAMEs</th><th>Exposure</th>"
      "<th>Wildcard</th><th>Org</th><th>Country</th><th>Sources</th></tr></thead><tbody>")
    for h in hosts:
        a("<tr><td><code>" + _esc(_field(h, "subdomain")) + "</code></td>"
          "<td>" + _esc_list(_field(h, "ips")) + "</td>"
          "<td>" + _esc_list(_field(h, "cnames")) + "</td>"
          "<td>" + _esc(_field(h, "exposure")) + "</td>"
          "<td>" + _esc(_field(h, "wildcard")) + "</td>"
          "<td>" + _esc(_field(h, "org")) + "</td>"
          "<td>" + _esc(_field(h, "country")) + "</td>"
          "<td>" + _esc_list(_field(h, "sources")) + "</td></tr>")
    a("</tbody></table>")
    if not hosts:
        a('<p class="meta">No hosts discovered.</p>')
    a("</section>")

    a('<section id="ports">')
    a("<h2>Host / port table</h2>")
    a("<table><thead><tr><th>Host</th><th>Proto</th><th>Port</th><th>Name</th><th>Product</th>"
      "<th>Version</th><th>CPE</th><th>State</th><th>Confidence</th><th>Source</th><th>Banner</th></tr></thead><tbody>")
    for h, s in services:
        a("<tr><td><code>" + _esc(_field(h, "subdomain")) + "</code></td>"
          "<td>" + _esc(_field(s, "proto")) + "</td>"
          '<td class="num">' + _esc(_field(s, "port")) + "</td>"
          "<td>" + _esc(_field(s, "name")) + "</td>"
          "<td>" + _esc(_field(s, "product")) + "</td>"
          "<td>" + _esc(_field(s, "version")) + "</td>"
          "<td>" + _esc_list(_field(s, "cpe")) + "</td>"
          "<td>" + _esc(_field(s, "state")) + "</td>"
          "<td>" + _esc(_field(s, "confidence")) + "</td>"
          "<td>" + _esc(_field(s, "source")) + "</td>"
          "<td><code>" + _esc(_field(s, "banner")) + "</code></td></tr>")
    a("</tbody></table>")
    if not services:
        a('<p class="meta">No services found.</p>')
    a("</section>")

    groups: dict[str, list[tuple[Any, Any]]] = {}
    for h, f in findings:
        groups.setdefault(_sev_key(_field(f, "severity")), []).append((h, f))

    a('<section id="findings">')
    a("<h2>Findings by severity</h2>")
    if not findings:
        a('<p class="meta">No findings.</p>')
    for sev in _ordered_severities():
        items = groups.get(sev.value)
        if not items:
            continue
        a("<h3>" + '<span class="badge sev-' + sev.value + '">' + _esc(sev.value) + "</span> "
          + str(len(items)) + "</h3>")
        for h, f in items:
            sev_key = _sev_key(_field(f, "severity"))
            a('<div class="finding">')
            a("<h4>" + '<span class="badge sev-' + sev_key + '">' + _esc(sev_key) + "</span> "
              + _esc(_field(f, "title")) + "</h4>")
            a('<p class="meta">Host: <code>' + _esc(_field(h, "subdomain")) + "</code>"
              + " | Rule: " + _esc(_field(f, "rule_id"))
              + " | Category: " + _esc(_enum_value(_field(f, "category")))
              + " | Action: " + _esc(_enum_value(_field(f, "action_type")))
              + " | Confidence: " + _esc(_field(f, "confidence"))
              + " | Source: " + _esc(_field(f, "source")) + "</p>")
            a("<p><strong>Why flagged:</strong> " + _esc(_field(f, "why_flagged")) + "</p>")
            a("<p><strong>Recommendation:</strong> " + _esc(_field(f, "recommendation")) + "</p>")
            a("<p><strong>Fix:</strong> " + _esc(_field(f, "fix")) + "</p>")
            evidence = _field(f, "evidence", []) or []
            if evidence:
                a("<p><strong>Evidence:</strong></p>")
                a('<ul class="tight">')
                for ev in evidence:
                    a("<li><code>" + _esc(ev) + "</code></li>")
                a("</ul>")
            refs = _field(f, "references", []) or []
            if refs:
                a('<p class="meta">References: ' + _esc_list(refs) + "</p>")
            attack = _field(f, "attack_ids", []) or []
            if attack:
                a('<p class="meta">Attack IDs: ' + _attack_ids_html(attack) + "</p>")
            rule_id = _field(f, "rule_id")
            for line in html_block(
                rule_id,
                include_attacker=show_attacker(rule_id, _field(f, "confidence")),
            ):
                a(line)
            a("</div>")
    a("</section>")

    a('<section id="cves">')
    a("<h2>Potentially affected CVEs</h2>")
    a('<div class="notice">Offline intelligence only. A host listed here is '
      "<strong>potentially affected</strong>, not confirmed vulnerable. "
      "Verify applicability before acting.</div>")
    a("<table><thead><tr><th>Host</th><th>CVE</th><th>Priority</th><th>Confidence</th>"
      "<th>KEV</th><th>EPSS</th><th>CVSS</th><th>Matched CPE</th><th>Source</th></tr></thead><tbody>")
    for h, c in cves:
        pri = str(_enum_value(_field(c, "priority")))
        a("<tr><td><code>" + _esc(_field(h, "subdomain")) + "</code></td>"
          "<td><code>" + _esc(_field(c, "id")) + "</code></td>"
          + '<td><span class="badge pri-' + _esc(pri) + '">' + _esc(pri) + "</span></td>"
          "<td>" + _esc(_field(c, "confidence")) + "</td>"
          "<td>" + _esc(_field(c, "kev")) + "</td>"
          + '<td class="num">' + _fmt_float(_field(c, "epss"), ".4f") + "</td>"
          + '<td class="num">' + _fmt_float(_field(c, "cvss"), ".1f") + "</td>"
          "<td><code>" + _esc(_field(c, "matched_cpe")) + "</code></td>"
          "<td>" + _esc(_field(c, "source")) + "</td></tr>")
    a("</tbody></table>")
    if not cves:
        a('<p class="meta">No CVE intelligence matched.</p>')
    a("</section>")

    sources_status = _field(result, "sources_status", {}) or {}
    a('<section id="sources">')
    a("<h2>Sources status</h2>")
    a("<table><thead><tr><th>Source</th><th>Status</th><th>Message</th></tr></thead><tbody>")
    for name in sorted(sources_status):
        st = sources_status[name]
        a("<tr><td>" + _esc(name) + "</td>"
          "<td>" + _esc(_field(st, "status")) + "</td>"
          "<td>" + _esc(_field(st, "message")) + "</td></tr>")
    a("</tbody></table>")
    if not sources_status:
        a('<p class="meta">No source status recorded.</p>')
    a("</section>")

    skipped = _field(result, "skipped_targets", []) or []
    a('<section id="skipped">')
    a("<h2>Skipped targets</h2>")
    a("<table><thead><tr><th>Target</th><th>Reason</th></tr></thead><tbody>")
    for s in skipped:
        a("<tr><td><code>" + _esc(_field(s, "target")) + "</code></td>"
          "<td>" + _esc(_field(s, "reason")) + "</td></tr>")
    a("</tbody></table>")
    if not skipped:
        a('<p class="meta">None.</p>')
    a("</section>")

    zones = _field(result, "wildcard_zones", []) or []
    if zones:
        a('<section id="wildcard">')
        a("<h2>Wildcard zones</h2>")
        a('<ul class="tight">')
        for z in zones:
            a("<li><code>" + _esc(z) + "</code></li>")
        a("</ul>")
        a("</section>")

    a("<footer>")
    a("<p>Generated by ShadowEnum Analyzer " + _esc(_field(result, "tool_version"))
      + " | schema " + _esc(_field(result, "schema_version")) + ". " + _esc(LEGAL_NOTICE) + "</p>")
    a("</footer>")

    a("</main>")
    a("</body>")
    a("</html>")
    return "\n".join(parts)


def write_html(result: ScanResult, path: str | Path) -> Path:
    """Render the report and write it to path (parents are created)."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_html(result), encoding="utf-8")
    return out
