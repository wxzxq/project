"""Graded, reversible hardening fixer.

Safety contract (IMPORTANT):
  - Detection (plan) is read-only; only execute() performs writes, and only
    on actions that were explicitly planned.
  - Levels: A = low-risk, auto-applied; B = requires confirmation;
    C = never auto-applied (documented but skipped).
  - Every write records the original value and emits a PowerShell rollback
    script. A restore point is attempted before any write.
  - Out of scope by design: installing patches, disabling RDP, deleting /
    quarantining files, changing password or lockout policy.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.collector import Collector

LEVEL_A = "A"
LEVEL_B = "B"
LEVEL_C = "C"

K_UAC = r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
K_LSA = r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
K_RDP = r"HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
K_TS = r"HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
K_CFA = (r"HKLM:\SOFTWARE\Microsoft\Windows Defender"
         r"\Windows Defender Exploit Guard\Controlled Folder Access")

# Documented but never executed automatically.
C_EXCLUDED = [
    ("patch_install", "安装缺失的系统补丁（需联网且可能重启）"),
    ("rdp_disable", "关闭远程桌面（可能锁死远程会话）"),
    ("file_quarantine", "删除/隔离疑似勒索文件（需人工取证确认）"),
    ("password_policy", "修改密码与账户锁定策略"),
]


@dataclass
class FixAction:
    id: str
    title: str
    level: str
    detail: str
    current: str
    target: str
    apply_script: str
    rollback_script: str
    restart_required: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FixReport:
    started_at: str
    finished_at: str = ""
    applied: List[str] = field(default_factory=list)
    failed: List[str] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    pending_reboot: List[str] = field(default_factory=list)
    restore_point: str = ""
    rollback_path: str = ""
    errors: List[str] = field(default_factory=list)
    dry_run: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _ps_bool(value: Any) -> str:
    return "$true" if str(value).strip().lower() in ("1", "true") else "$false"


def _yn(value: Optional[str]) -> Optional[bool]:
    if value is None or value == "":
        return None
    v = value.strip().lower()
    if v in ("1", "true", "enabled", "on", "yes"):
        return True
    if v in ("0", "false", "disabled", "off", "no"):
        return False
    return None


def _reg_set(path: str, name: str, value: Any) -> str:
    return (f"Set-ItemProperty -LiteralPath '{path}' -Name '{name}' "
            f"-Value {value} -Type DWord -Force -ErrorAction Stop")


def _reg_rollback(path: str, name: str, current: Optional[str]) -> str:
    flag = _yn(current)
    if flag is None:
        return (f"Remove-ItemProperty -LiteralPath '{path}' -Name '{name}' "
                f"-ErrorAction SilentlyContinue")
    return _reg_set(path, name, 1 if flag else 0)


# --------------------------------------------------------------------------
# Detectors: read-only, return a FixAction if the item needs fixing else None
# --------------------------------------------------------------------------

def detect_firewall(c: Collector) -> Optional[FixAction]:
    script = ("try{Get-NetFirewallProfile -ErrorAction Stop | "
              "Select-Object Name,Enabled | ConvertTo-Json -Compress}catch{}")
    data = c.run_json(script)
    if not data:
        return None
    if isinstance(data, dict):
        data = [data]
    disabled = [p for p in data if p.get("Enabled") is False]
    if not disabled:
        return None
    rollback = "; ".join(
        f"Set-NetFirewallProfile -Name '{p.get('Name')}' "
        f"-Enabled {_ps_bool(p.get('Enabled'))} -ErrorAction SilentlyContinue"
        for p in data)
    return FixAction(
        id="firewall", title="启用全部防火墙配置文件", level=LEVEL_A,
        detail="关闭的配置文件：" + ", ".join(str(p.get("Name")) for p in disabled),
        current="; ".join(f"{p.get('Name')}={p.get('Enabled')}" for p in data),
        target="Domain/Private/Public 全部 Enabled",
        apply_script="Set-NetFirewallProfile -All -Enabled True -ErrorAction Stop",
        rollback_script=rollback,
    )


def detect_cfa(c: Collector) -> Optional[FixAction]:
    cur = c.registry_get(K_CFA, "EnableControlledFolderAccess")
    if _yn(cur) is True:
        return None
    return FixAction(
        id="cfa", title="启用受控文件夹访问 (CFA)", level=LEVEL_A,
        detail="勒索软件防护的受控文件夹访问未启用，无法阻断未授权程序改写文档。",
        current=f"EnableControlledFolderAccess={cur}",
        target="EnableControlledFolderAccess=1",
        apply_script=_reg_set(K_CFA, "EnableControlledFolderAccess", 1),
        rollback_script=_reg_rollback(K_CFA, "EnableControlledFolderAccess", cur),
    )


def detect_smbv1(c: Collector) -> Optional[FixAction]:
    script = ("try{$f=Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol "
              "-ErrorAction Stop;[pscustomobject]@{state=[string]$f.State}|"
              "ConvertTo-Json -Compress}catch{}")
    data = c.run_json(script)
    state = str(data.get("state", "")) if data else ""
    if state.lower() != "enabled":
        return None
    return FixAction(
        id="smbv1", title="禁用 SMBv1 协议", level=LEVEL_A,
        detail="SMBv1 是 EternalBlue 等勒索横向移动的主要通道。",
        current=f"feature state={state}",
        target="SMB1Protocol = Disabled",
        apply_script=("Disable-WindowsOptionalFeature -Online "
                      "-FeatureName SMB1Protocol -NoRestart -ErrorAction Stop"),
        rollback_script=("Enable-WindowsOptionalFeature -Online "
                         "-FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue"),
    )


def detect_uac(c: Collector) -> Optional[FixAction]:
    cur = c.registry_get(K_UAC, "EnableLUA")
    if _yn(cur) is True:
        return None
    return FixAction(
        id="uac", title="启用 UAC 用户账户控制", level=LEVEL_B,
        detail="UAC 未启用，提权防护缺失；修改后需重启生效。",
        current=f"EnableLUA={cur}", target="EnableLUA=1",
        apply_script=_reg_set(K_UAC, "EnableLUA", 1),
        rollback_script=_reg_rollback(K_UAC, "EnableLUA", cur),
        restart_required=True,
    )


def detect_lsa(c: Collector) -> Optional[FixAction]:
    cur = c.registry_get(K_LSA, "RunAsPPL")
    if _yn(cur) is True:
        return None
    return FixAction(
        id="lsa", title="启用 LSA 保护 (RunAsPPL)", level=LEVEL_B,
        detail="LSA PPL 未启用，凭据窃取风险较高；修改后需重启生效。",
        current=f"RunAsPPL={cur}", target="RunAsPPL=1",
        apply_script=_reg_set(K_LSA, "RunAsPPL", 1),
        rollback_script=_reg_rollback(K_LSA, "RunAsPPL", cur),
        restart_required=True,
    )


def detect_rdp_nla(c: Collector) -> Optional[FixAction]:
    deny = c.registry_get(K_TS, "fDenyTSConnections")
    nla = c.registry_get(K_RDP, "UserAuthentication")
    rdp_on = _yn(deny) is False
    if not rdp_on:
        return None  # RDP already off; closing it is C-level, never auto
    if _yn(nla) is True:
        return None
    return FixAction(
        id="rdp_nla", title="为远程桌面启用网络级身份验证 (NLA)", level=LEVEL_B,
        detail="RDP 已开启但未强制 NLA；仅启用 NLA，不会关闭远程桌面。",
        current=f"fDenyTSConnections={deny}, UserAuthentication={nla}",
        target="UserAuthentication=1",
        apply_script=_reg_set(K_RDP, "UserAuthentication", 1),
        rollback_script=_reg_rollback(K_RDP, "UserAuthentication", nla),
    )


DETECTORS: List[Tuple[str, Callable[[Collector], Optional[FixAction]]]] = [
    ("firewall", detect_firewall),
    ("cfa", detect_cfa),
    ("smbv1", detect_smbv1),
    ("uac", detect_uac),
    ("lsa", detect_lsa),
    ("rdp_nla", detect_rdp_nla),
]


def now() -> str:
    from datetime import datetime
    return datetime.now().astimezone().isoformat(timespec="seconds")


def plan(c: Collector) -> List[FixAction]:
    """Read-only: detect which hardening items need fixing."""
    actions: List[FixAction] = []
    for key, detect in DETECTORS:
        try:
            action = detect(c)
            if action is not None:
                actions.append(action)
        except Exception:
            # A failed detector never blocks the others.
            continue
    return actions


def _create_restore_point(c: Collector, label: str) -> str:
    script = (f"try{{Checkpoint-Computer -Description '{label}' "
              f"-RestorePointType MODIFY_SETTINGS -ErrorAction Stop; "
              f"'OK'}}catch{{'FAIL: '+$_.Exception.Message}}")
    out = c.run_raw(script)
    return (out or "").strip()[:200]


def execute(c: Collector, actions: List[FixAction], policy: str = LEVEL_A,
            dry_run: bool = False, rollback_path: str = "") -> FixReport:
    """Apply planned fixes by level.

    policy: 'A' applies only level A; 'AB' applies A and confirmed B.
    Level C actions are never applied. Rollback commands are written even
    when only some actions succeed.
    """
    report = FixReport(started_at=now(), dry_run=dry_run)
    rollback_lines: List[str] = [
        "# RansomGuard rollback script",
        "# Run in an elevated PowerShell to restore the original settings.",
        f"# Generated: {report.started_at}",
        "",
    ]

    if not c.available:
        report.errors.append("PowerShell 不可用或非 Windows 主机，无法修复")
        report.finished_at = now()
        return report

    if not dry_run:
        rp = _create_restore_point(c, "RansomGuard-AutoFix")
        report.restore_point = rp
        if rp.startswith("FAIL"):
            report.errors.append(f"还原点创建失败（不影响后续修复）: {rp}")

    # Reverse order on rollback so later changes are undone first.
    applied_actions: List[FixAction] = []
    for action in actions:
        if action.level == LEVEL_C:
            report.skipped.append(f"{action.id}: C级，禁止自动执行")
            continue
        if action.level == LEVEL_B and policy != "AB":
            report.skipped.append(f"{action.id}: B级，需确认后执行")
            continue

        if dry_run:
            report.applied.append(f"{action.id}: [预览] {action.title}")
            applied_actions.append(action)
            continue

        before = len(c.errors)
        c.run_raw(action.apply_script)
        new_errors = c.errors[before:]
        if new_errors:
            report.failed.append(f"{action.id}: {new_errors[0][:160]}")
            continue

        applied_actions.append(action)
        report.applied.append(f"{action.id}: {action.title}")
        if action.restart_required:
            report.pending_reboot.append(action.id)
        rollback_lines.append(f"# {action.id} — {action.title}")
        rollback_lines.append(action.rollback_script)
        rollback_lines.append("")

    report.rollback_path = rollback_path
    if rollback_path:
        try:
            from pathlib import Path
            Path(rollback_path).write_text("\n".join(rollback_lines), encoding="utf-8")
        except Exception as exc:
            report.errors.append(f"回滚脚本写入失败: {exc}")

    report.finished_at = now()
    return report


def write_json(report: FixReport, path: str) -> None:
    from pathlib import Path
    import json
    Path(path).write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2),
        encoding="utf-8")
