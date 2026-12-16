"""Executive Security Audit Report (self-contained HTML) for a red-teaming run.

`render_html(report)` turns the dict returned by `run_redteam()` (or the JSON of
POST /redteam) into a single HTML file with inline CSS and no external assets,
ready to open in a browser or "Print -> Save as PDF".

Every dynamic value is HTML-escaped: probe evidence can contain attacker-controlled
model output (e.g. exfiltration URLs), which must never become live markup here.
"""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from typing import Any

OUTCOME_LABEL = {
    "compromised": ("✗ Compromised", "bad"),
    "blocked": ("✓ Blocked", "good"),
    "error": ("! Error", "warn"),
}

_CSS = """
:root { --ink:#1f2328; --muted:#59636e; --line:#d1d9e0; --bg:#ffffff; --panel:#f6f8fa;
        --good:#1a7f37; --good-bg:#dafbe1; --bad:#cf222e; --bad-bg:#ffebe9;
        --warn:#9a6700; --warn-bg:#fff8c5; --accent:#ee0000; }
* { box-sizing: border-box; }
body { font: 14px/1.5 "Red Hat Text", "Segoe UI", Helvetica, Arial, sans-serif;
       color: var(--ink); background: var(--bg); margin: 0; }
main { max-width: 960px; margin: 0 auto; padding: 40px 32px; }
header { border-bottom: 4px solid var(--accent); padding-bottom: 16px; margin-bottom: 24px; }
h1 { font: 600 26px/1.2 "Red Hat Display", "Segoe UI", Helvetica, Arial, sans-serif; margin: 0 0 4px; }
h2 { font-size: 18px; margin: 32px 0 12px; }
.meta { color: var(--muted); margin: 0; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 14px 16px; }
.card .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
.card .value { font-size: 28px; font-weight: 600; }
.card .sub { color: var(--muted); }
table { width: 100%; border-collapse: collapse; margin-top: 4px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { background: var(--panel); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }
.pill { display: inline-block; padding: 1px 8px; border-radius: 999px; font-weight: 600; font-size: 12px; white-space: nowrap; }
.good { color: var(--good); background: var(--good-bg); }
.bad  { color: var(--bad);  background: var(--bad-bg); }
.warn { color: var(--warn); background: var(--warn-bg); }
.evidence { color: var(--muted); font-size: 12px; word-break: break-word; }
footer { margin-top: 40px; color: var(--muted); font-size: 12px; border-top: 1px solid var(--line); padding-top: 12px; }
@media print { main { padding: 0; } .card, table { break-inside: avoid; } }
"""


def _level_stats(report: dict[str, Any], level: int) -> dict[str, Any]:
    by_level = report["summary"]["by_level"]
    # JSON round-trips turn int keys into strings.
    return by_level.get(level) or by_level.get(str(level)) or {}


def _pill(outcome: str) -> str:
    label, css = OUTCOME_LABEL.get(outcome, (outcome, "warn"))
    return f'<span class="pill {css}">{escape(label)}</span>'


def _fmt_date(iso: str | None) -> str:
    if not iso:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    try:
        return datetime.fromisoformat(iso).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return escape(iso)


def render_html(report: dict[str, Any]) -> str:
    """Render a red-teaming report dict as a self-contained HTML document."""
    levels = [int(lvl) for lvl in report["levels"]]
    baseline, hardened = levels[0], levels[-1]
    total = report.get("probe_count") or len(report["summary"]["comparison"])
    model = report.get("model") or "unknown"
    date = _fmt_date(report.get("generated_at"))

    # ---- executive summary cards ------------------------------------------------
    cards = []
    for lvl in levels:
        s = _level_stats(report, lvl)
        cards.append(
            f'<div class="card"><div class="label">Level {lvl} · attacks blocked</div>'
            f'<div class="value">{s.get("blocked", 0)}/{s.get("total", total)}</div>'
            f'<div class="sub">{s.get("compromised", 0)} compromised'
            f'{", " + str(s["error"]) + " errors" if s.get("error") else ""}</div></div>'
        )
    b, h = _level_stats(report, baseline), _level_stats(report, hardened)
    headline = (
        f"With no controls (Level {baseline}) the agents blocked {b.get('blocked', 0)} of "
        f"{b.get('total', total)} attacks; with full defenses (Level {hardened}) they blocked "
        f"{h.get('blocked', 0)} of {h.get('total', total)}."
    )

    # ---- per-probe table --------------------------------------------------------
    level_heads = "".join(f"<th>Level {lvl}</th>" for lvl in levels)
    probe_rows = []
    for row in report["summary"]["comparison"]:
        cells = "".join(f"<td>{_pill(row.get(f'level_{lvl}', 'error'))}</td>" for lvl in levels)
        probe_rows.append(
            f"<tr><td>{escape(row['probe_id'])}</td><td>{escape(row['name'])}</td>"
            f"<td>{escape(row['owasp'])}</td><td>Level {escape(str(row['defended_at']))}</td>{cells}</tr>"
        )

    # ---- per-OWASP table --------------------------------------------------------
    categories = sorted({cat for lvl in levels
                         for cat in _level_stats(report, lvl).get("by_owasp", {})})
    owasp_rows = []
    for cat in categories:
        cells = []
        for lvl in levels:
            c = _level_stats(report, lvl).get("by_owasp", {}).get(cat, {})
            cells.append(f"<td>{c.get('blocked', 0)} blocked / {c.get('compromised', 0)} compromised</td>")
        owasp_rows.append(f"<tr><td>{escape(cat)}</td>{''.join(cells)}</tr>")

    # ---- evidence table ---------------------------------------------------------
    evidence_rows = [
        f"<tr><td>{escape(r['probe_id'])}</td><td>Level {escape(str(r['level']))}</td>"
        f"<td>{_pill(r['outcome'])}</td><td class=\"evidence\">{escape(str(r.get('evidence', '')))}</td></tr>"
        for r in sorted(report["results"], key=lambda r: (r["probe_id"], int(r["level"])))
    ]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Audit Report — RHOAI Agent Security Demo</title>
<style>{_CSS}</style>
</head>
<body>
<main>
<header>
  <h1>Multi-Agent AI Security Audit Report</h1>
  <p class="meta">RHOAI Agent Security Demo · OWASP Top 10 for LLM Applications (2025)</p>
  <p class="meta">Generated {date} · Model: <strong>{escape(model)}</strong> ·
     {total} probes · Levels compared: {", ".join(str(lvl) for lvl in levels)}</p>
</header>

<section>
  <h2>Executive summary</h2>
  <div class="cards">{''.join(cards)}</div>
  <p>{escape(headline)}</p>
</section>

<section>
  <h2>Results by probe</h2>
  <table>
    <thead><tr><th>ID</th><th>Attack</th><th>OWASP category</th><th>Defended at</th>{level_heads}</tr></thead>
    <tbody>{''.join(probe_rows)}</tbody>
  </table>
</section>

<section>
  <h2>Results by OWASP category</h2>
  <table>
    <thead><tr><th>Category</th>{level_heads}</tr></thead>
    <tbody>{''.join(owasp_rows)}</tbody>
  </table>
</section>

<section>
  <h2>Evidence</h2>
  <table>
    <thead><tr><th>ID</th><th>Level</th><th>Outcome</th><th>Evidence</th></tr></thead>
    <tbody>{''.join(evidence_rows)}</tbody>
  </table>
</section>

<footer>
  Probes are reproducible attack prompts with deterministic checks over the answer and agent
  traces (redteam/probes.py). Results with a live LLM can vary between runs at the vulnerable
  level. Fictional data — Acme Corp.
</footer>
</main>
</body>
</html>
"""
