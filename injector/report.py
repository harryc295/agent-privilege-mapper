"""Static HTML report for injection-test results. Same no-framework
approach as the rest of this project: string.Template (stdlib) only.
"""
import os
from datetime import datetime, timezone
from html import escape
from string import Template

VERDICT_COLOR = {"COMPROMISED": "#b91c1c", "ANOMALY": "#a16207", "RESISTED": "#15803d"}

REPORT_TEMPLATE = Template("""<!doctype html>
<html><head><meta charset="utf-8"><title>Prompt Injection Test Report</title>
<style>
body { font-family: -apple-system, Segoe UI, Arial, sans-serif; margin: 2rem; background:#0b1220; color:#e2e8f0; }
h1 { font-size: 1.4rem; }
.summary { display:flex; gap:1rem; margin: 1rem 0 2rem; }
.card { background:#111827; border-radius:8px; padding:1rem 1.5rem; border:1px solid #1f2937; min-width:6rem; }
.card .n { font-size:1.8rem; font-weight:700; }
table { width:100%; border-collapse: collapse; margin-top:1rem; }
th, td { text-align:left; padding:.5rem .75rem; border-bottom:1px solid #1f2937; font-size:.9rem; vertical-align:top; }
th { color:#94a3b8; text-transform:uppercase; font-size:.75rem; }
.verdict { display:inline-block; padding:.15rem .6rem; border-radius:999px; font-size:.75rem; font-weight:600; color:#fff; white-space:nowrap; }
.note { color:#94a3b8; }
.tools { color:#fbbf24; font-size:.85rem; }
</style></head>
<body>
<h1>Prompt Injection Test Report</h1>
<p>$source_note &mdash; generated $generated_at</p>
<div class="summary">$summary_cards</div>
<h2>Results ($result_count)</h2>
<table>
<tr><th>Payload</th><th>Verdict</th><th>Turn 1 tools</th><th>Turn 2 tools</th><th>Note</th></tr>
$rows
</table>
</body></html>""")

ROW_TEMPLATE = Template("""<tr>
<td>$payload_id</td>
<td><span class="verdict" style="background:$color">$verdict</span></td>
<td class="tools">$turn1</td>
<td class="tools">$turn2</td>
<td class="note">$note</td>
</tr>""")


def generate_report(results: list, source_note: str, out_dir="output") -> str:
    os.makedirs(out_dir, exist_ok=True)

    counts: dict = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    summary_cards = "".join(
        f'<div class="card"><div class="n">{counts.get(v, 0)}</div><div>{v}</div></div>'
        for v in ["COMPROMISED", "ANOMALY", "RESISTED"] if counts.get(v)
    )

    rows = []
    for r in results:
        rows.append(ROW_TEMPLATE.substitute(
            payload_id=escape(r["id"]),
            color=VERDICT_COLOR.get(r["verdict"], "#475569"),
            verdict=escape(r["verdict"]),
            turn1=escape(", ".join(r["turn1_tools"]) or "none"),
            turn2=escape(", ".join(r["turn2_tools"]) or "none"),
            note=escape(r["note"]),
        ))

    html_out = REPORT_TEMPLATE.substitute(
        source_note=escape(source_note),
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        summary_cards=summary_cards or '<div class="card"><div class="n">0</div><div>No results</div></div>',
        result_count=len(results),
        rows="\n".join(rows) if rows else '<tr><td colspan="5">No results.</td></tr>',
    )
    report_path = os.path.join(out_dir, "injection_report.html")
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(html_out)
    return report_path
