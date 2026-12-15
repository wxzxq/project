"""Real check pages: patch / harden / canary, backed by RansomGuard modules."""
from __future__ import annotations

import os
import tempfile
from tkinter import messagebox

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

        # Hardening page only: graded fix controls.
        self.fix_bar = None
        self.btn_fix_a = None
        self.btn_fix_ab = None
        if module == "harden":
            self.fix_bar = ctk.CTkFrame(self, fg_color="transparent")
            self.fix_bar.pack(fill="x", padx=24, pady=(0, 4))
            ctk.CTkButton(
                self.fix_bar, text="预览修复", width=110,
                fg_color="transparent", border_width=1,
                command=self._preview_fix).pack(side="left")
            self.btn_fix_a = ctk.CTkButton(
                self.fix_bar, text="修复 A 级", width=120,
                fg_color="#107C10", command=lambda: self._apply_fix("A"))
            self.btn_fix_a.pack(side="left", padx=8)
            self.btn_fix_ab = ctk.CTkButton(
                self.fix_bar, text="修复 A+B 级", width=130,
                fg_color="#CA5010", command=lambda: self._apply_fix("AB"))
            self.btn_fix_ab.pack(side="left", padx=8)
            ctk.CTkLabel(
                self.fix_bar, text="A级=低风险自动 · B级=改动注册表/部分需重启 · 全程可回滚",
                font=ctk.CTkFont(size=11), text_color=("gray45", "gray60")
            ).pack(side="left", padx=12)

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

    # ---- hardening fix interactions -------------------------------------

    def _preview_fix(self) -> None:
        """Read-only: show what would be fixed, without changing anything."""
        if not self.app:
            return
        actions = self.app.service.plan_fixes()
        if not actions:
            messagebox.showinfo("修复预览", "未发现需要修复的加固项。", parent=self)
            return
        lines = ["以下项目将被修复（当前仅为预览，未修改系统）：\n"]
        for a in actions:
            tag = "A级·自动" if a.level == "A" else "B级·需确认"
            restart = "（需重启）" if a.restart_required else ""
            lines.append(f"[{tag}] {a.title}{restart}")
            lines.append(f"   当前：{a.current}")
            lines.append(f"   目标：{a.target}\n")
        lines.append("点击「修复 A 级」仅执行低风险项；")
        lines.append("点击「修复 A+B 级」前会再次确认。")
        messagebox.showinfo("修复预览", "\n".join(lines), parent=self)
        self.app.set_status(f"修复预览：{len(actions)} 项待处理（未修改系统）")

    def _apply_fix(self, policy: str) -> None:
        if not self.app:
            return
        actions = self.app.service.plan_fixes()
        if not actions:
            messagebox.showinfo("自动修复", "未发现需要修复的加固项。", parent=self)
            return
        if policy == "AB":
            b_actions = [a for a in actions if a.level == "B"]
            msg = (f"即将执行 {len(actions)} 项加固修复，其中 B 级 {len(b_actions)} 项"
                   "会修改注册表，部分需重启后生效。\n\n"
                   + "\n".join(f"· {a.title}" for a in actions)
                   + "\n\n每项都会生成回滚脚本。确认继续？")
            if not messagebox.askyesno("确认 B 级修复", msg, parent=self):
                self.app.set_status("已取消修复")
                return

        rollback = os.path.join(
            tempfile.gettempdir(),
            f"rguard_rollback_{'ab' if policy == 'AB' else 'a'}.ps1")
        self.btn_fix_a.configure(state="disabled")
        self.btn_fix_ab.configure(state="disabled")
        self.app.set_status("正在执行加固修复…")
        self.app.service.start_fix(
            actions, policy, rollback, self._on_fix_done, self.app)

    def _on_fix_done(self, report, error) -> None:
        if self.btn_fix_a is not None:
            self.btn_fix_a.configure(state="normal")
            self.btn_fix_ab.configure(state="normal")
        if error:
            messagebox.showerror("修复失败", error, parent=self)
            if self.app:
                self.app.set_status(f"修复失败：{error}")
            return
        lines = [f"已修复 {len(report.applied)} 项",
                 f"跳过 {len(report.skipped)} 项",
                 f"失败 {len(report.failed)} 项"]
        if report.pending_reboot:
            lines.append(f"需重启生效：{', '.join(report.pending_reboot)}")
        lines.append(f"\n回滚脚本：{report.rollback_path}")
        for err in report.errors:
            lines.append(f"提示：{err}")
        remaining = self.app.service.plan_fixes() if self.app else []
        lines.append(f"复检剩余待修复：{len(remaining)} 项")
        messagebox.showinfo("修复完成", "\n".join(lines), parent=self)
        if self.app:
            self.app.set_status(
                f"修复完成 · 已修 {len(report.applied)} 项 · 剩余 {len(remaining)} 项")
        self.refresh()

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
