"""Reporting module: console, JSON and HTML output."""
from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path
from typing import Dict

from core.models import ScanReport, Severity

SEV_COLOR = {
    Severity.CRITICAL: "#c0392b",
    Severity.HIGH: "#e67e22",
    Severity.MEDIUM: "#d4a017",
    Severity.LOW: "#2980b9",
    Severity.INFO: "#7f8c8d",
    Severity.OK: "#27ae60",
}


def print_console(report: ScanReport) -> None:
    print("=" * 68)
    print(f" RansomGuard 安全自查报告")
    print(f" 主机: {report.host}")
    print(f" 开始: {report.started_at}   结束: {report.finished_at}")
    print(f" 总体评级: {report.worst}   统计: {report.counts()}")
    print("=" * 68)
    for r in report.results:
        print(f"\n[{r.module}] 评级={r.worst} 用时≈{r.elapsed_ms}ms")
        if r.error:
            print(f"  ! {r.error}")
        for f in r.findings:
            print(f"  - [{f.severity:8}] {f.title}")
            if f.detail:
                print(f"      说明: {f.detail}")
            if f.evidence:
                ev = f.evidence.replace("\n", " | ")
                print(f"      证据: {ev[:240]}")
            if f.remediation:
                print(f"      建议: {f.remediation}")
    print("\n" + "=" * 68)
    print(" 本报告为只读自查结果，不构成完整性保证；请结合人工复核。")
    print("=" * 68)


def write_json(report: ScanReport, path: str) -> None:
    data = report.to_dict()
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def write_html(report: ScanReport, path: str) -> None:
    counts: Dict[str, int] = report.counts()
    rows = []
    for r in report.results:
        for f in r.findings:
            color = SEV_COLOR.get(f.severity, "#7f8c8d")
            rows.append(
                "<tr>"
                f"<td><span style='background:{color};color:#fff;padding:2px 8px;border-radius:10px;font-size:12px'>{html.escape(f.severity)}</span></td>"
                f"<td>{html.escape(r.module)}</td>"
                f"<td><b>{html.escape(f.title)}</b><br><small>{html.escape(f.detail)}</small></td>"
                f"<td><small>{html.escape(f.evidence[:300])}</small></td>"
                f"<td><small>{html.escape(f.remediation)}</small></td>"
                "</tr>"
            )
    count_html = " ".join(f"{html.escape(k)}: {v}" for k, v in counts.items())
    doc = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>RansomGuard 自查报告</title>
<style>
body{{font-family:system-ui,'Microsoft YaHei',sans-serif;margin:24px;color:#222}}
h1{{font-size:22px}} h2{{font-size:16px;color:#555}}
table{{border-collapse:collapse;width:100%;font-size:13px}}
th,td{{border:1px solid #ddd;padding:8px;vertical-align:top;text-align:left}}
th{{background:#f4f4f4}}
.meta{{color:#666;font-size:13px;margin-bottom:16px}}
</style></head><body>
<h1>RansomGuard 勒索病毒补丁与防护自查报告</h1>
<div class="meta">主机：{html.escape(report.host)}　总体评级：<b>{html.escape(report.worst)}</b>　统计：{html.escape(count_html)}</div>
<div class="meta">开始：{html.escape(report.started_at)}　结束：{html.escape(report.finished_at)}</div>
<h2>检查明细</h2>
<table><thead><tr><th>级别</th><th>模块</th><th>检查项</th><th>证据</th><th>修复建议</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<p style="color:#888;font-size:12px">本报告为只读自查结果，不构成完整性保证；请结合人工复核。</p>
</body></html>"""
    Path(path).write_text(doc, encoding="utf-8")
