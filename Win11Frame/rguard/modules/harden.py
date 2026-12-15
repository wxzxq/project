"""Security hardening baseline module (read-only).

Checks ransomware-relevant Windows settings. Reports findings and advice only;
never changes system state.
"""
from __future__ import annotations

import time
from typing import Optional

from core.collector import Collector, IS_WINDOWS
from core.models import Finding, ModuleResult, Severity

MODULE = "harden"


def _yn(value: Optional[str]) -> Optional[bool]:
    """Interpret a registry value as a boolean-ish flag."""
    if value is None or value == "":
        return None
    v = value.strip().lower()
    if v in ("1", "true", "enabled", "on", "yes"):
        return True
    if v in ("0", "false", "disabled", "off", "no"):
        return False
    return None


def check_smbv1(c: Collector, res: ModuleResult) -> None:
    """SMBv1 enabled is a classic ransomware lateral-movement vector."""
    script = (
        "try{$f=Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol "
        "-ErrorAction Stop; [pscustomobject]@{state=[string]$f.State} | "
        "ConvertTo-Json -Compress}catch{}"
    )
    data = c.run_json(script)
    if not data:
        # Fallback: registry)
        state = c.registry_get(r"HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1")
        enabled = _yn(state) is True
        evidence = f"registry SMB1={state}"
    else:
        enabled = str(data.get("state", "")).lower() == "enabled"
        evidence = f"feature state={data.get('state')}"
    if enabled:
        res.add(Finding(MODULE, "smbv1", "SMBv1 协议处于启用状态", Severity.HIGH,
                        "SMBv1 缺乏现代防护，是勒索病毒横向移动（如 EternalBlue）的主要通道。",
                        evidence, "禁用 SMBv1：Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol"))
    else:
        res.add(Finding(MODULE, "smbv1", "SMBv1 未启用", Severity.OK,
                        "未发现启用的 SMBv1。", evidence, ""))


def check_rdp(c: Collector, res: ModuleResult) -> None:
    """RDP exposure check (read-only)."""
    deny = c.registry_get(r"HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")
    nla = c.registry_get(
        r"HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
        "UserAuthentication")
    rdp_on = _yn(deny) is False  # fDenyTSConnections=0 means RDP allowed
    if rdp_on:
        nla_ok = _yn(nla) is True
        if nla_ok:
            res.add(Finding(MODULE, "rdp", "远程桌面开启（已启用 NLA）", Severity.LOW,
                            "RDP 已开启但启用了网络级别身份验证，风险相对可控。",
                            f"fDenyTSConnections={deny}, UserAuthentication={nla}",
                            "如非必要关闭 RDP，或限制来源 IP，禁止对公网开放 3389。"))
        else:
            res.add(Finding(MODULE, "rdp", "远程桌面开启且未强制 NLA", Severity.HIGH,
                            "RDP 开启且未启用网络级别身份验证，存在暴力破解与漏洞利用风险。",
                            f"fDenyTSConnections={deny}, UserAuthentication={nla}",
                            "启用 NLA，限制 3389 端口访问范围，禁止对公网暴露。"))
    else:
        res.add(Finding(MODULE, "rdp", "远程桌面未开启", Severity.OK,
                        "RDP 处于关闭状态。", f"fDenyTSConnections={deny}", ""))


def check_uac(c: Collector, res: ModuleResult) -> None:
    enable_lua = c.registry_get(
        r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
    ok = _yn(enable_lua) is True
    res.add(Finding(
        MODULE, "uac", "UAC 状态", Severity.OK if ok else Severity.MEDIUM,
        "用户账户控制已启用。" if ok else "UAC 未启用或状态未知，提权防护缺失。",
        f"EnableLUA={enable_lua}",
        "" if ok else "将 EnableLUA 设为 1 并重启；日常使用非管理员账户。"))


def check_firewall(c: Collector, res: ModuleResult) -> None:
    script = (
        "try{Get-NetFirewallProfile -ErrorAction Stop | "
        "Select-Object Name,Enabled | ConvertTo-Json -Compress}catch{}"
    )
    data = c.run_json(script)
    if not data:
        res.add(Finding(MODULE, "firewall", "防火墙状态检查跳过", Severity.INFO,
                        "无法读取防火墙配置。", "", "手动检查域/专用/公用配置文件是否启用。"))
        return
    if isinstance(data, dict):
        data = [data]
    disabled = [str(p.get("Name")) for p in data if p.get("Enabled") is False]
    if disabled:
        res.add(Finding(MODULE, "firewall", "存在关闭的防火墙配置文件", Severity.HIGH,
                        "以下防火墙配置文件处于关闭状态：" + ", ".join(disabled),
                        str(data), "启用所有防火墙配置文件：Set-NetFirewallProfile -All -Enabled True"))
    else:
        res.add(Finding(MODULE, "firewall", "防火墙全部启用", Severity.OK,
                        "所有防火墙配置文件均已启用。", str(data), ""))


def check_shadow_copies(c: Collector, res: ModuleResult) -> None:
    """Volume Shadow Copies are a common ransomware deletion target."""
    script = (
        "$o = Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue; "
        "if($o){$c=($o|Measure-Object).Count}else{$c=0}; "
        "[pscustomobject]@{count=$c} | ConvertTo-Json -Compress"
    )
    data = c.run_json(script)
    count = int(data.get("count", 0)) if data else 0
    if count > 0:
        res.add(Finding(MODULE, "vss", f"检测到 {count} 个卷影副本", Severity.OK,
                        "存在可用于恢复的卷影副本。", str(data), ""))
    else:
        res.add(Finding(MODULE, "vss", "未检测到卷影副本", Severity.MEDIUM,
                        "没有可用的卷影副本，勒索加密后将难以本地回滚文件。", str(data),
                        "建立系统还原点或定期备份，并确认备份离线/异地保存。"))


def check_lsa_protection(c: Collector, res: ModuleResult) -> None:
    run_as_ppl = c.registry_get(r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL")
    ok = _yn(run_as_ppl) is True
    res.add(Finding(
        MODULE, "lsa", "LSA 保护 (RunAsPPL)",
        Severity.OK if ok else Severity.MEDIUM,
        "LSA 已启用 PPL 保护，可缓解凭据窃取。" if ok else "LSA PPL 未启用，凭据窃取风险较高。",
        f"RunAsPPL={run_as_ppl}",
        "" if ok else "在策略中启用“对 LSA 使用凭据保护/RunAsPPL”，并配合 Credential Guard。"))


def check_controlled_folder_access(c: Collector, res: ModuleResult) -> None:
    """Defender Controlled Folder Access (ransomware file-write protection)."""
    key = r"HKLM:\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access"
    enable = c.registry_get(key, "EnableControlledFolderAccess")
    ok = _yn(enable) is True
    res.add(Finding(
        MODULE, "cfa", "受控文件夹访问 (CFA)",
        Severity.OK if ok else Severity.MEDIUM,
        "CFA 已启用，可阻断未授权程序改写受保护文件夹。" if ok else "受控文件夹访问未启用。",
        f"EnableControlledFolderAccess={enable}",
        "" if ok else "在 Windows 安全中心启用勒索软件防护 / 受控文件夹访问。"))


CHECKS = [
    check_smbv1, check_rdp, check_uac, check_firewall,
    check_shadow_copies, check_lsa_protection, check_controlled_folder_access,
]


def run(collector: Collector) -> ModuleResult:
    started = time.time()
    result = ModuleResult(module=MODULE)
    if not collector.available:
        result.error = "当前主机非 Windows 或 PowerShell 不可用，跳过防护基线检查"
        return result
    for fn in CHECKS:
        try:
            fn(collector, result)
        except Exception as exc:  # keep one failed check from aborting the module
            result.add(Finding(MODULE, fn.__name__, "检查项执行异常", Severity.INFO,
                               str(exc), "", "手动复核该检查项。"))
    result.elapsed_ms = int((time.time() - started) * 1000)
    return result
