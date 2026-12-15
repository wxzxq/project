"""RansomGuard GUI - Win11 Fluent-style shell around the RansomGuard engine.

Run:  python app.py
All checks are read-only: no system changes, no credentials, no uploads.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import customtkinter as ctk
from ui.theme import apply_appearance
from ui.widgets import NavButton
from services import ScanService
from pages.overview import OverviewPage
from pages.checks import CheckPage
from pages.reports import ReportsPage
from pages.settings import SettingsPage

APP_TITLE = "RansomGuard"
APP_VERSION = "2.0"

# Page registry: (key, label, icon, factory)
PAGES = [
    ("overview", "概览", "⌂", lambda host, app: OverviewPage(host, app)),
    ("patch", "补丁核查", "▤",
     lambda host, app: CheckPage(host, app, "patch", "补丁核查", "▤",
                                 "离线 CVE 目录比对 · 缺失补丁发现")),
    ("harden", "防护基线", "⚙",
     lambda host, app: CheckPage(host, app, "harden", "防护基线", "⚙",
                                 "SMBv1 / RDP / 防火墙 / 卷影副本等 7 项配置")),
    ("canary", "痕迹检测", "◈",
     lambda host, app: CheckPage(host, app, "canary", "痕迹检测", "◈",
                                 "勒索信文件名与常见加密扩展名扫描")),
    ("reports", "报告中心", "▦", lambda host, app: ReportsPage(host, app)),
    ("settings", "设置", "◐", lambda host, app: SettingsPage(host, app)),
]


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        apply_appearance("system", "blue")
        self.title(f"{APP_TITLE}  v{APP_VERSION}")
        self.geometry("1080x680")
        self.minsize(880, 560)
        self.service = ScanService()
        self._pages = {}
        self._current = None

        self._build_sidebar()
        self._build_content()
        self._build_statusbar()

        for key, label, icon, factory in PAGES:
            self._nav_buttons[key].configure(
                command=lambda k=key: self.show_page(k))
        self.show_page("overview")

    def _build_sidebar(self):
        side = ctk.CTkFrame(self, width=200, corner_radius=0,
                            fg_color=("gray92", "gray15"))
        side.pack(side="left", fill="y")
        side.pack_propagate(False)

        brand = ctk.CTkFrame(side, fg_color="transparent")
        brand.pack(fill="x", padx=16, pady=(18, 20))
        logo = ctk.CTkLabel(brand, text="RG", width=34, height=34,
                            corner_radius=9, fg_color="#0067C0",
                            text_color="#FFFFFF",
                            font=ctk.CTkFont(size=14, weight="bold"))
        logo.pack(side="left")
        txt = ctk.CTkFrame(brand, fg_color="transparent")
        txt.pack(side="left", padx=10)
        ctk.CTkLabel(txt, text=APP_TITLE,
                     font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w")
        ctk.CTkLabel(txt, text="勒索防护自查 · 只读",
                     font=ctk.CTkFont(size=11),
                     text_color=("gray40", "gray65")).pack(anchor="w")

        ctk.CTkLabel(side, text="导航", font=ctk.CTkFont(size=11),
                     text_color=("gray40", "gray65")).pack(
            anchor="w", padx=20, pady=(4, 6))
        self._nav_buttons = {}
        for key, label, icon, factory in PAGES:
            btn = NavButton(side, text=label, icon=icon)
            btn.pack(fill="x", padx=10, pady=2)
            self._nav_buttons[key] = btn
            if key == "settings":
                btn.pack_configure(pady=(24, 2))

        theme_box = ctk.CTkFrame(side, fg_color="transparent")
        theme_box.pack(fill="x", padx=16, pady=(20, 16), side="bottom")
        ctk.CTkLabel(theme_box, text="外观", font=ctk.CTkFont(size=11),
                     text_color=("gray40", "gray65")).pack(anchor="w")
        self._theme_menu = ctk.CTkOptionMenu(
            theme_box, values=["system", "light", "dark"], width=150,
            command=self._change_theme)
        self._theme_menu.set("system")
        self._theme_menu.pack(anchor="w", pady=(4, 0))

    def _build_content(self):
        self._container = ctk.CTkFrame(self, corner_radius=0,
                                       fg_color="transparent")
        self._container.pack(side="right", fill="both", expand=True)

    def _build_statusbar(self):
        self._status = ctk.CTkLabel(
            self, text="就绪", anchor="w", height=24,
            font=ctk.CTkFont(size=11), text_color=("gray40", "gray65"))
        self._status.pack(side="bottom", fill="x", padx=16)

    def _change_theme(self, mode: str):
        apply_appearance(mode, "blue")
        self.set_status(f"外观已切换：{mode}")

    def show_page(self, key: str):
        for k, btn in self._nav_buttons.items():
            btn.set_active(k == key)
        if key not in self._pages:
            factory = next((f for k, _, _, f in PAGES if k == key), None)
            if factory is None:
                return
            self._pages[key] = factory(self._container, self)
        for k, page in self._pages.items():
            if k == key:
                page.pack(fill="both", expand=True)
            else:
                page.pack_forget()
        self._current = key
        page = self._pages[key]
        if hasattr(page, "on_show"):
            page.on_show()

    def start_scan(self, modules, roots=None) -> bool:
        """Kick off a read-only scan; all pages refresh when it finishes."""
        ok = self.service.start(modules, roots, self._on_scan_done, self)
        if not ok:
            self.set_status("已有扫描正在进行，请稍候")
        return ok

    def _on_scan_done(self, report, error) -> None:
        for page in self._pages.values():
            if hasattr(page, "refresh"):
                try:
                    page.refresh()
                except Exception:
                    pass
        if error:
            self.set_status(f"扫描失败：{error}")
        elif report is not None:
            self.set_status(
                f"扫描完成 · 总体评级 {report.worst} · "
                f"{len(report.all_findings)} 项检查")

    def set_status(self, text: str):
        self._status.configure(text=text)


def main():
    App().mainloop()


def selftest() -> None:
    """Headless check used to verify a frozen build; writes result to temp."""
    import tempfile
    out = os.path.join(tempfile.gettempdir(), "rguard_gui_selftest.txt")
    lines = []
    try:
        from services import ScanService
        from modules import patch as rg_patch
        entries = rg_patch.load_catalog()
        svc = ScanService()
        lines.append(f"catalog_entries={len(entries)}")
        lines.append(f"data_path={rg_patch.DATA_PATH}")
        lines.append(f"powershell_available={svc.available}")
        lines.append("result=OK")
    except Exception as exc:
        lines.append(f"result=FAIL: {exc}")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        main()
