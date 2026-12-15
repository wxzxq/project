"""Overview dashboard backed by the real RansomGuard scan report."""
from __future__ import annotations

import customtkinter as ctk

from services import MODULE_LABELS, Severity
from ui.page import Page
from ui.widgets import Card, MetricCard, StatusPill


class OverviewPage(Page):
    title = "概览"

    def __init__(self, master, app=None):
        super().__init__(master, app)
        self.header("安全概览", "RansomGuard · 勒索病毒补丁与防护自查（只读）")

        metrics = ctk.CTkFrame(self, fg_color="transparent")
        metrics.pack(fill="x", padx=24, pady=(18, 6))
        for i in range(4):
            metrics.columnconfigure(i, weight=1)
        self.m_critical = MetricCard(metrics, "高危", "—", "#C42B1C")
        self.m_medium = MetricCard(metrics, "中危", "—", "#CA5010")
        self.m_ok = MetricCard(metrics, "通过", "—", "#107C10")
        self.m_total = MetricCard(metrics, "检查项", "—", "#0067C0")
        for i, card in enumerate((self.m_critical, self.m_medium,
                                  self.m_ok, self.m_total)):
            card.grid(row=0, column=i, sticky="ew",
                      padx=(0 if i == 0 else 8, 0))

        actions = ctk.CTkFrame(self, fg_color="transparent")
        actions.pack(fill="x", padx=24, pady=(8, 10))
        self.btn_scan = ctk.CTkButton(
            actions, text="全面扫描", width=150, command=self._run_full)
        self.btn_scan.pack(side="left")
        ctk.CTkButton(
            actions, text="报告中心", width=140, fg_color="transparent",
            border_width=1,
            command=lambda: self.app.show_page("reports") if self.app else None,
        ).pack(side="left", padx=8)
        self.scan_hint = ctk.CTkLabel(
            actions, text="", font=ctk.CTkFont(size=12),
            text_color=("gray40", "gray65"))
        self.scan_hint.pack(side="left", padx=12)

        card = Card(self, title="模块状态")
        card.pack(fill="both", expand=True, padx=24, pady=(4, 20))
        self.rows = {}
        for name, key, icon in (
            ("补丁核查", "patch", "▤"),
            ("防护基线", "harden", "⚙"),
            ("痕迹检测", "canary", "◈"),
        ):
            row = ctk.CTkFrame(card, fg_color=("gray90", "gray20"),
                               corner_radius=8)
            row.pack(fill="x", padx=14, pady=5)
            pill = StatusPill(row, "INFO")
            pill.pack(side="left", padx=(12, 10), pady=8)
            ctk.CTkLabel(row, text=name,
                         font=ctk.CTkFont(size=13)).pack(side="left")
            note = ctk.CTkLabel(row, text="未运行",
                                font=ctk.CTkFont(size=12),
                                text_color=("gray40", "gray65"))
            note.pack(side="right", padx=12)
            self.rows[key] = (pill, note)

    def _run_full(self) -> None:
        if not self.app:
            return
        self.btn_scan.configure(state="disabled", text="扫描中…")
        self.scan_hint.configure(text="正在检查补丁与系统配置，请稍候…")
        self.app.set_status("全面扫描已启动 · 后台执行")
        self.app.start_scan(["patch", "harden", "canary"])

    def refresh(self) -> None:
        report = self.app.service.last_report if self.app else None
        self.btn_scan.configure(state="normal", text="全面扫描")

        if report is None:
            for card in (self.m_critical, self.m_medium, self.m_ok, self.m_total):
                card.set("—")
            self.scan_hint.configure(text="尚未运行扫描")
            for key, (pill, note) in self.rows.items():
                pill.set("INFO")
                note.configure(text="未运行")
            return

        counts = report.counts()
        self.m_critical.set(str(counts.get(Severity.CRITICAL, 0)), "#C42B1C")
        self.m_medium.set(str(counts.get(Severity.HIGH, 0) +
                               counts.get(Severity.MEDIUM, 0)), "#CA5010")
        self.m_ok.set(str(counts.get(Severity.OK, 0)), "#107C10")
        self.m_total.set(str(len(report.all_findings)), "#0067C0")
        self.scan_hint.configure(
            text=f"总体评级 {report.worst} · 完成于 {report.finished_at[-8:]}")

        for key, (pill, note) in self.rows.items():
            result = self.app.service.result_for(key)
            if result is None:
                pill.set("INFO")
                note.configure(text="未运行")
            else:
                pill.set(result.worst)
                note.configure(text=f"{len(result.findings)} 项检查")

    def on_show(self) -> None:
        self.refresh()
        if self.app:
            self.app.set_status("概览页 · 点击「全面扫描」开始真实自查")
