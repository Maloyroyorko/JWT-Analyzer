"""HTML report rendering with escaped untrusted token fields."""
from __future__ import annotations
import html, json
from pathlib import Path

def write_html(report: dict, destination: str) -> None:
    safe = html.escape(json.dumps(report, indent=2, ensure_ascii=False))
    findings = report.get("findings", [])
    rows = []
    for item in findings:
        rows.append("<tr><td>" + html.escape(str(item.get("severity",""))) +
                    "</td><td>" + html.escape(str(item.get("code",""))) +
                    "</td><td>" + html.escape(str(item.get("title",""))) +
                    "</td><td>" + html.escape(str(item.get("detail",""))) + "</td></tr>")
    document = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>JWT Sentinel Security Report</title><style>
:root{color-scheme:dark}body{font:15px system-ui;background:#101318;color:#edf2f7;margin:0;padding:2rem}
main{max-width:1100px;margin:auto}h1{letter-spacing:.04em}p{color:#b7c0cc}
section{background:#1b2029;border:1px solid #303946;border-radius:12px;padding:1rem;margin:1rem 0}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:.7rem;border-bottom:1px solid #303946;vertical-align:top}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#11151b;padding:1rem;border-radius:8px}
</style></head><body><main><h1>JWT SENTINEL</h1><p>Security analysis report · Maloy Roy Orko — Web Security Insights</p>
<section><h2>Findings</h2><table><thead><tr><th>Severity</th><th>Code</th><th>Finding</th><th>Details</th></tr></thead><tbody>""" + "".join(rows) + """</tbody></table></section>
<section><h2>Complete machine-readable result</h2><pre>""" + safe + """</pre></section>
<p>Unverified JWT claims are attacker-controlled input. Findings require contextual validation.</p>
</main></body></html>"""
    Path(destination).write_text(document, encoding="utf-8")
