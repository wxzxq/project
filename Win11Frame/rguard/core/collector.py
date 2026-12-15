"""Windows read-only collectors backed by PowerShell.

Safety contract:
  - Only read-only cmdlets are used (Get-*, Test-*, [registry]::GetValue, etc.).
  - No credentials are read, no data leaves the host, no system changes are made.
  - Every call has a timeout and is skipped gracefully on non-Windows hosts.
"""
from __future__ import annotations

import json
import platform
import subprocess
import sys
from typing import Any, List, Optional

IS_WINDOWS = platform.system().lower() == "windows"

PS_EXE_CANDIDATES = ["powershell.exe", "pwsh"]


def _ps_exe() -> Optional[str]:
    for exe in PS_EXE_CANDIDATES:
        try:
            subprocess.run([exe, "-NoProfile", "-Command", "exit 0"],
                           capture_output=True, timeout=6,
                           creationflags=_no_window_flag())
            return exe
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            continue
    return None


def _no_window_flag() -> int:
    if sys.platform == "win32":
        return getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return 0


class Collector:
    """Thin wrapper to run a read-only PowerShell snippet and parse its output."""

    def __init__(self, timeout: int = 25):
        self.timeout = timeout
        self.ps_exe = _ps_exe() if IS_WINDOWS else None
        self.errors: List[str] = []

    @property
    def available(self) -> bool:
        return self.ps_exe is not None

    def run_raw(self, script: str) -> Optional[str]:
        """Run a PowerShell snippet, return stdout text or None on failure."""
        if not self.available:
            self.errors.append("PowerShell unavailable or non-Windows host")
            return None
        cmd = [self.ps_exe, "-NoProfile", "-NonInteractive",
               "-ExecutionPolicy", "Bypass", "-Command", script]
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                timeout=self.timeout, creationflags=_no_window_flag(),
            )
        except subprocess.TimeoutExpired:
            self.errors.append(f"PowerShell timed out: {script[:60]}...")
            return None
        except OSError as exc:
            self.errors.append(f"PowerShell launch failed: {exc}")
            return None
        if proc.returncode != 0 and not proc.stdout.strip():
            self.errors.append(f"PowerShell error: {proc.stderr.strip()[:160]}")
            return None
        return proc.stdout.strip()

    def run_json(self, script: str) -> Optional[Any]:
        """Run a snippet expected to emit JSON to stdout."""
        out = self.run_raw(script)
        if not out:
            return None
        start = out.find("{")
        arr = out.find("[")
        if arr != -1 and (start == -1 or arr < start):
            start = arr
        if start == -1:
            return None
        try:
            return json.loads(out[start:])
        except json.JSONDecodeError as exc:
            self.errors.append(f"JSON parse failed: {exc}")
            return None

    def registry_get(self, path: str, name: str) -> Optional[Any]:
        """Read a single registry value (read-only)."""
        script = (
            "$p={path!r};$n={name!r};"
            "try{{$v=(Get-ItemProperty -LiteralPath $p -Name $n -ErrorAction Stop).$n;"
            "if($v -is [array]){{$v -join ','}}else{{[string]$v}}}}catch{{''}}"
        ).format(path=path, name=name)
        out = self.run_raw(script)
        return out if out else None
