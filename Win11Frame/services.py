"""Business bridge: exposes RansomGuard detection capabilities to the GUI.

Design notes:
  - The bundled RansomGuard code lives in ./rguard and is imported as plain
    top-level packages (core, modules), so no business logic had to change.
  - Scans run in a daemon worker thread; the completion callback is dispatched
    back to the Tk main loop via app.after(), so the UI never blocks.
  - All operations remain read-only: no system changes, no credentials, no
    network uploads.
"""
from __future__ import annotations

import os
import platform
import sys
import threading
from typing import Any, Callable, List, Optional

_HERE = os.path.dirname(os.path.abspath(__file__))
_RGUARD = os.path.join(_HERE, "rguard")
if _RGUARD not in sys.path:
    sys.path.insert(0, _RGUARD)

from core.collector import Collector
from core.models import ScanReport, Severity
from modules import patch, harden, canary, report as rg_report, fixer

MODULE_LABELS = {
    "patch": "补丁核查",
    "harden": "防护基线",
    "canary": "痕迹检测",
}


def host_name() -> str:
    return f"{platform.node()} ({platform.system()} {platform.release()})"


class ScanService:
    """Holds the collector and the most recent report for all pages."""

    def __init__(self):
        self.collector = Collector()
        self.last_report: Optional[ScanReport] = None
        self.scanning = False

    @property
    def available(self) -> bool:
        return self.collector.available

    def result_for(self, module: str):
        if not self.last_report:
            return None
        return next((r for r in self.last_report.results
                     if r.module == module), None)

    def start(self, modules: List[str], roots: Optional[List[str]],
              done: Callable[[Optional[ScanReport], Optional[str]], None],
              app) -> bool:
        """Start an async scan. `done` is invoked on the Tk main thread."""
        if self.scanning:
            return False
        self.scanning = True

        def worker() -> None:
            rep: Optional[ScanReport] = None
            error: Optional[str] = None
            try:
                rep = ScanReport(host=host_name(), started_at=ScanReport.now())
                for name in modules:
                    if name == "patch":
                        rep.results.append(patch.run(self.collector))
                    elif name == "harden":
                        rep.results.append(harden.run(self.collector))
                    elif name == "canary":
                        rep.results.append(canary.run(self.collector, roots=roots))
                rep.finished_at = ScanReport.now()
                self.last_report = rep
            except Exception as exc:  # never let a worker exception kill the UI
                error = str(exc)
            finally:
                self.scanning = False
                try:
                    app.after(0, lambda: done(rep, error))
                except Exception:
                    pass

        threading.Thread(target=worker, daemon=True, name="rguard-scan").start()
        return True

    def export_json(self, path: str) -> None:
        if self.last_report is not None:
            rg_report.write_json(self.last_report, path)

    def export_html(self, path: str) -> None:
        if self.last_report is not None:
            rg_report.write_html(self.last_report, path)

    # ---- graded hardening fix -------------------------------------------
    def plan_fixes(self):
        """Read-only: return the list of FixAction objects to repair."""
        return fixer.plan(self.collector)

    def start_fix(self, actions, policy: str, rollback_path: str,
                  done: Callable[[Any, Optional[str]], None], app) -> bool:
        """Apply fixes in a worker thread; `done` runs on the Tk main thread."""
        if self.scanning:
            return False
        self.scanning = True

        def worker() -> None:
            rep = None
            error = None
            try:
                rep = fixer.execute(self.collector, actions, policy=policy,
                                    dry_run=False, rollback_path=rollback_path)
            except Exception as exc:
                error = str(exc)
            finally:
                self.scanning = False
                try:
                    app.after(0, lambda: done(rep, error))
                except Exception:
                    pass

        threading.Thread(target=worker, daemon=True, name="rguard-fix").start()
        return True
