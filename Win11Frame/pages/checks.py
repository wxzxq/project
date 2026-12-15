"""Real check pages: patch / harden / canary, backed by RansomGuard modules."""
from __future__ import annotations

import customtkinter as ctk

from ui.findings import render_findings
from ui.page import Page
from ui.widgets import StatusPill


class CheckPage(Page):
    """One page per detection module, driven by the shared ScanService."""

    def __init__(self, master, app=None, module: str = "patch",
                 label: str = "补丁核查", icon: str = "▤",
                 description: str = ""):
        super().__init__(master, app)
        self.module = module
        self.label = label
        self.header(f"{icon}  {label}",
                    description or f"RansomGuard {label} · 只读检测，不修改系统")

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=24, pady=(16, 4))
        self.btn_run = ctk.CTkButton(bar, text="运行检查", width=130,
                                     command=self._run)
        self.btn_run.pack(side="left")
        self.badge = ctk.CTkLabel(bar, text="未运行",
                                  font=ctk.CTkFont(size=12),
                                  text_color=("gray40", "gray65"))
        self.badge.pack(side="left", padx=12)

        self.entry_roots = None
        if module == "canary":
            ctk.CTkLabel(bar, text="扫描目录：",
                         font=ctk.CTkFont(size=12)).pack(side="left", padx=(24, 4))
            self.entry_roots = ctk.CTkEntry(
                bar, width=280,
                placeholder_text="留空 = 用户目录 / 临时目录；多个用逗号分隔")
            self.entry_roots.pack(side="left")

        tip = ctk.CTkLabel(
            self, text="结果按风险从高到低排列 · 仅按文件特征与系统配置判断，请结合人工复核",
            font=ctk.CTkFont(size=11), text_color=("gray45", "gray60"))
        tip.pack(anchor="w", padx=24, pady=(0, 4))

        self.scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.scroll.pack(fill="both", expand=True, padx=24, pady=(2, 20))

    def _run(self) -> None:
        if not self.app:
            return
        roots = None
        if self.module == "canary" and self.entry_roots is not None:
            raw = self.entry_roots.get().strip()
            roots = [p.strip() for p in raw.replace(";", ",").split(",")
                     if p.strip()] or None
        self.btn_run.configure(state="disabled", text="检查中…")
        self.badge.configure(text="正在采集系统信息…")
        self.app.set_status(f"{self.label}：正在执行只读检查…")
        self.app.start_scan([self.module], roots=roots)

    def refresh(self) -> None:
        result = self.app.service.result_for(self.module) if self.app else None
        count = render_findings(self.scroll, result)
        if result is None:
            self.badge.configure(text="未运行")
        else:
            self.badge.configure(text=f"评级 {result.worst} · {count} 项")
            if self.app:
                self.app.set_status(f"{self.label}完成 · {count} 项 · 评级 {result.worst}")
        self.btn_run.configure(state="normal", text="运行检查")

    def on_show(self) -> None:
        if self.app:
            self.app.set_status(f"{self.label}页面 · 点击「运行检查」开始")
