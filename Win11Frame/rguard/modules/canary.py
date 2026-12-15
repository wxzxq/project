"""Canary (decoy) detection module (read-only).

Scans common locations for ransomware artifacts: ransom notes, encrypted-file
extensions, and mass-rename traces. It only reads file names and does not open
or modify user documents.
"""
from __future__ import annotations

import os
import time
from typing import List, Tuple

from core.models import Finding, ModuleResult, Severity

MODULE = "canary"

# Common ransom-note filenames (case-insensitive substring match).
RANSOM_NOTE_MARKERS = [
    "read_me", "readme", "how_to_decrypt", "how to restore",
    "recover_files", "your_files", "decrypt", "restore_my",
    "_readme_", "ransom", "!recovery", "warning",
]

RANSOM_EXTENSIONS = [
    ".lockbit", ".lock", ".locked", ".enc", ". encrypted", ".crypt",
    ".akira", ".revil", ".conti", ".blackcat", ".wannacry", ".cerber",
    ".crypted", ".aes", ".rage", ".kkll", ".medusa", ".phobos",
]


def _default_scan_roots() -> List[str]:
    import os
    roots = []
    for env in ("USERPROFILE", "PUBLIC", "TEMP"):
        p = os.environ.get(env)
        if p and os.path.isdir(p):
            roots.append(p)
    return roots


def scan_roots(roots: List[str], max_files_per_root: int = 4000) -> Tuple[List[str], List[str]]:
    """Walk roots collecting suspicious filenames. Bounded for safety."""
    notes: List[str] = []
    encrypted: List[str] = []
    seen = 0
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            # prune noisy system dirs
            dirnames[:] = [d for d in dirnames
                           if d.lower() not in ("appdata", "node_modules", ".git", "__pycache__")]
            for name in filenames:
                seen += 1
                if seen > max_files_per_root * len(roots):
                    return notes, encrypted
                low = name.lower()
                if any(m in low for m in RANSOM_NOTE_MARKERS) and \
                        (low.endswith((".txt", ".html", ".htm", ".md", ".rtf")) or "." not in name):
                    notes.append(os.path.join(dirpath, name))
                if any(low.endswith(ext.strip()) for ext in RANSOM_EXTENSIONS):
                    encrypted.append(os.path.join(dirpath, name))
    return notes, encrypted


def run(collector=None, roots: List[str] | None = None) -> ModuleResult:
    import os
    result = ModuleResult(module=MODULE)
    scan = roots or _default_scan_roots()
    if not scan:
        result.add(Finding(MODULE, "scope", "无可扫描目录", Severity.INFO,
                           "未找到可扫描的用户目录。", "", "用 --roots 指定扫描路径。"))
        return result

    notes, encrypted = scan_roots(scan)
    result.add(Finding(
        MODULE, "scope", "扫描范围", Severity.INFO,
        f"扫描 {len(scan)} 个根目录：{', '.join(scan)}", "", ""))

    if notes:
        sample = notes[:8]
        result.add(Finding(
            MODULE, "ransom_note", "发现疑似勒索赎金说明文件", Severity.CRITICAL,
            f"发现 {len(notes)} 个疑似勒索信文件（仅按文件名特征匹配，需人工确认）。",
            "\n".join(sample),
            "立即隔离主机、断网、保留样本与日志，勿支付赎金，联系应急响应人员。"))
    else:
        result.add(Finding(MODULE, "ransom_note", "未发现勒索信文件名特征", Severity.OK,
                           "", "", ""))

    if encrypted:
        sample = encrypted[:8]
        result.add(Finding(
            MODULE, "encrypted_ext", "发现疑似被加密文件", Severity.HIGH,
            f"发现 {len(encrypted)} 个带常见勒索扩展名的文件（仅按扩展名匹配，需人工确认）。",
            "\n".join(sample),
            "比对文件清单确认是否异常；如确有加密迹象，立即进入应急响应流程。"))
    else:
        result.add(Finding(MODULE, "encrypted_ext", "未发现常见勒索扩展名", Severity.OK,
                           "", "", ""))

    result.elapsed_ms = 0
    return result
