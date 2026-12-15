"""Patch / CVE audit module (read-only).

Compares installed hotfix KB numbers against an offline ransomware-focused
CVE catalog, and reports missing or unverifiable patches.
"""
from __future__ import annotations

import json
import os
import sys
import time
from typing import Any, Dict, List, Set

from core.collector import Collector
from core.models import Finding, ModuleResult, Severity


def _resource_path(relative: str) -> str:
    """Resolve a resource path for both source runs and PyInstaller --onefile.

    PyInstaller extracts bundled data to a temp dir exposed as sys._MEIPASS;
    normal runs resolve relative to the project root via __file__.
    """
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return os.path.join(base, relative)
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), relative)


DATA_PATH = _resource_path(os.path.join("data", "cve_catalog.json"))


def load_catalog() -> List[Dict[str, Any]]:
    with open(DATA_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh).get("entries", [])


def installed_kbs(collector: Collector) -> Set[str]:
    """Get installed hotfix IDs via CIM (read-only)."""
    script = (
        "Get-HotFix -ErrorAction SilentlyContinue | "
        "ForEach-Object { $_.HotFixID } | ConvertTo-Json -Compress"
    )
    data = collector.run_json(script)
    if data is None:
        return set()
    if isinstance(data, str):
        return {data.upper()}
    return {str(k).upper() for k in data if str(k).strip()}


def build_os_profile(collector: Collector) -> Dict[str, str]:
    script = (
        "$k='HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion';"
        "$p=Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue;"
        "[pscustomobject]@{ProductName=[string]$p.ProductName;"
        "CurrentBuild=[string]$p.CurrentBuild;"
        "UBR=[string]$p.UBR} | ConvertTo-Json -Compress"
    )
    data = collector.run_json(script)
    return data if isinstance(data, dict) else {}


def run(collector: Collector) -> ModuleResult:
    started = time.time()
    result = ModuleResult(module="patch")

    if not collector.available:
        result.error = "补丁核查需要 Windows + PowerShell，当前环境不可用"
        result.add(Finding("patch", "availability", "采集环境不可用",
                           Severity.INFO, result.error,
                           remediation="请在 Windows 主机并以管理员权限运行"))
        return result

    kbs = installed_kbs(collector)
    os_info = collector.registry_get(
        r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName") or "Windows"
    build = collector.registry_get(
        r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild") or ""

    result.add(Finding(
        module="patch", check="inventory", title="已安装补丁清单已读取",
        severity=Severity.INFO,
        detail=f"检测到 {len(kbs)} 个已安装 Hotfix",
        evidence=", ".join(sorted(kbs)[:12]) + ("..." if len(kbs) > 12 else ""),
    ))

    catalog = load_catalog()
    for entry in catalog:
        required: List[str] = entry.get("kb", [])
        # Entries without KB are application-level checks, not OS patch checks.
        if not required:
            result.add(Finding(
                module="patch", check=entry["cve"], title=entry["name"],
                severity=Severity.INFO,
                detail="应用层漏洞，无法通过系统补丁清单判定，需应用侧自查",
                evidence=f"检查点：{entry.get('check_hint', '')}",
                remediation=entry.get("remediation", ""),
            ))
            continue
        matched = [kb for kb in required if kb.upper() in kbs]
        if matched:
            result.add(Finding(
                module="patch", check=entry["cve"],
                title=f"{entry['cve']} 已覆盖",
                severity=Severity.OK,
                detail=f"检测到修复补丁：{', '.join(matched)}",
                evidence=f"{os.environ.get('OS', 'Windows')} Build {build}" if build else "",
                remediation="无需处理，保持补丁为新状态",
            ))
        else:
            sev = entry.get("severity", Severity.HIGH)
            result.add(Finding(
                module="patch", check=entry["cve"],
                title=f"{entry['cve']} {entry['name']} — 未在已装补丁中发现修复 KB",
                severity=sev,
                detail=(f"未在已安装补丁清单中找到任一修复 KB "
                        f"({', '.join(required)})。注意：补丁可能被累计更新替代，"
                        f"请结合系统版本人工核实。"),
                evidence=f"检查点：{entry.get('check_hint', '')}",
                remediation=entry.get("remediation", ""),
            ))

    result.elapsed_ms = int((time.time() - started) * 1000)
    return result
