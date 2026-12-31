from __future__ import annotations

import csv
import datetime
import html as _html
import json
from typing import List

from .banner_ui import err, ok

class Exporter:
    @staticmethod
    def to_csv(events: List[dict], out_path: str) -> None:
        if not events:
            return
        keys = list(events[0].keys())
        with open(out_path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader()
            w.writerows({**ev, "data": {"details": "[REDACTED]"}} if "data" in ev else ev
                        for ev in events)

    @staticmethod
    def to_html(events: List[dict], out_path: str) -> None:
        rows = ""
        for ev in events:
            sev   = ev.get("severity", "MEDIUM")
            color = {"CRITICAL": "#ff4444", "HIGH": "#ff8800",
                     "MEDIUM": "#ffcc00", "LOW": "#44bb44"}.get(sev, "#ccc")
            data  = _html.escape(json.dumps({"details": "[REDACTED]"}, indent=2))
            e     = _html.escape
            rows += (
                f"<tr>"
                f"<td>{e(str(ev.get('timestamp','')))}</td>"
                f"<td><span style='color:{color};font-weight:bold'>{e(str(ev.get('tag','')))}</span></td>"
                f"<td>{e(str(ev.get('proto','')))}</td>"
                f"<td>{e(str(ev.get('src_ip','')))}:{e(str(ev.get('src_port','')))}</td>"
                f"<td>{e(str(ev.get('dst_ip','')))}:{e(str(ev.get('dst_port','')))}</td>"
                f"<td>{e(str(ev.get('geo_src','') or ''))}</td>"
                f"<td><pre style='margin:0;font-size:11px'>{data}</pre></td>"
                f"</tr>\n"
            )

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>OCTOPUS Report — {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}</title>
<style>
  body  {{ background:#0d0d0d; color:#e0e0e0; font-family:monospace; margin:20px; }}
  h1    {{ color:#cc44ff; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th    {{ background:#1a1a2e; color:#cc44ff; padding:8px; text-align:left; }}
  td    {{ padding:6px 8px; border-bottom:1px solid #222; vertical-align:top; }}
  tr:hover td {{ background:#1a1a1a; }}
  pre   {{ background:#111; padding:4px; border-radius:3px; }}
  .badge{{ display:inline-block; padding:2px 6px; border-radius:3px; font-size:11px; }}
</style>
</head>
<body>
<h1>🐙 OCTOPUS — Credential Hunt Report</h1>
<p>Generated: {datetime.datetime.now().isoformat()} | Total Events: {len(events)}</p>
<table>
<tr>
  <th>Timestamp</th><th>Tag</th><th>Protocol</th>
  <th>Source</th><th>Destination</th><th>Geo</th><th>Data</th>
</tr>
{rows}
</table>
</body>
</html>"""
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(html)

    @classmethod
    def export(cls, fmt: str, json_file: str, out_path: str) -> None:
        try:
            with open(json_file, "r", encoding="utf-8") as f:
                events = json.load(f)
        except Exception as e:
            err(f"Cannot read events: {e}")
            return

        if fmt == "csv":
            cls.to_csv(events, out_path)
        elif fmt == "html":
            cls.to_html(events, out_path)
        elif fmt == "json":
            import shutil
            shutil.copy(json_file, out_path)
        ok(f"Exported {len(events)} events → {out_path}")
