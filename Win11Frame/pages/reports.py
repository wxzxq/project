"""Report center: summarize the latest scan and export JSON / HTML."""
from __future__ import annotations

from tkinter import filedialog

import customtkinter as ctk

from services import MODULE_LABELS
from ui.findings import render_findings
from ui.page import Page
from ui.widgets import Card


class ReportsPage(Page):
    def __init__(self, master, app=None):
        super().__init__(master, app)
        self.header("报告中心", "最近一次自查结果 · 可导出 JSON / HTML")

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=24, pady=(16, 4))
        ctk.CTkButton(bar, text="导出 JSON", width=130,
                      command=lambda: self._export("json")).pack(side="left")
        ctk.CTkButton(bar, text="导出 HTML", width=130,
                      command=lambda: self._export("html")).pack(side="left", padx=8)
        ctk.CTkButton(bar, text="重新扫描", width=130,
                      fg_color="transparent", border_width=1,
                      command=self._rescan).pack(side="left", padx=8)

        self.summary = Card(self, title="报告摘要")
        self.summary.pack(fill="x", padx=24, pady=(8, 6))
        self.lbl_summary = ctk.CTkLabel(
            self.summary, text="尚未运行扫描。请先在概览页或检查页执行检测。",
            font=ctk.CTkFont(size=13), wraplength=760, justify="left",
            text_color=("gray40", "gray65"))
        self.lbl_summary.pack(anchor="w", padx=16, pady=(0, 14))

        self.scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.scroll.pack(fill="both", expand=True, padx=24, pady=(2, 20))

    def _export(self, kind: str) -> None:
        if not self.app:
            return
        if self.app.service.last_report is None:
            self.app.set_status("暂无报告可导出，请先运行扫描")
            return
        ext = ".json" if kind == "json" else ".html"
        path = filedialog.asksaveasfilename(
            title=f"导出 {kind.upper()} 报告", defaultextension=ext,
            filetypes=[(f"{kind.upper()} 文件", f"*{ext}"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            if kind == "json":
                self.app.service.export_json(path)
            else:
                self.app.service.export_html(path)
            self.app.set_status(f"{kind.upper()} 报告已导出：{path}")
        except Exception as exc:
            self.app.set_status(f"导出失败：{exc}")

    def _rescan(self) -> None:
        if self.app:
            self.app.show_page("overview")
            self.app._pages["overview"]._run_full()

    def refresh(self) -> None:
        for widget in list(self.scroll.winfo_children()):
            widget.destroy()

        report = self.app.service.last_report if self.app else None
        if report is None:
            self.lbl_summary.configure(
                text="尚未运行扫描。请先在概览页或检查页执行检测。")
            return

        self.lbl_summary.configure(
            text=(f"主机：{report.host}\n"
                  f"开始：{report.started_at}    结束：{report.finished_at}\n"
                  f"总体评级：{report.worst}    统计：{report.counts()}"))

        for result in report.results:
            label = MODULE_LABELS.get(result.module, result.module)
            ctk.CTkLabel(
                self.scroll, text=f"{label}  ·  评级 {result.worst}",
                font=ctk.CTkFont(size=14, weight="bold"),
            ).pack(anchor="w", padx=4, pady=(12, 2))
            holder = ctk.CTkFrame(self.scroll, fg_color="transparent")
            holder.pack(fill="x")
            render_findings(holder, result)

    def on_show(self) -> None:
        self.refresh()
        if self.app:
            self.app.set_status("报告中心 · 最近一次扫描结果")
