"""Shared renderer for RansomGuard findings inside Fluent-style cards."""
from __future__ import annotations

import customtkinter as ctk

from services import Severity
from ui.widgets import StatusPill


def render_findings(parent, result) -> int:
    """Clear `parent` and draw all findings of a ModuleResult.

    Returns the number of findings rendered. Safe when `result` is None.
    """
    for widget in list(parent.winfo_children()):
        widget.destroy()

    if result is None:
        ctk.CTkLabel(
            parent,
            text="尚无检查结果。点击上方「运行检查」开始检测。",
            font=ctk.CTkFont(size=13),
            text_color=("gray40", "gray65"),
        ).pack(padx=16, pady=28, anchor="nw")
        return 0

    if result.error:
        ctk.CTkLabel(
            parent, text=f"模块提示：{result.error}",
            font=ctk.CTkFont(size=13), text_color="#CA5010",
            wraplength=760, justify="left",
        ).pack(fill="x", padx=16, pady=(14, 4), anchor="w")

    findings = sorted(
        result.findings,
        key=lambda f: Severity.ORDER.get(f.severity, 99),
    )
    for finding in findings:
        card = ctk.CTkFrame(
            parent, corner_radius=10, fg_color=("gray90", "gray20"),
            border_width=1, border_color=("gray75", "gray32"))
        card.pack(fill="x", padx=2, pady=5)

        head = ctk.CTkFrame(card, fg_color="transparent")
        head.pack(fill="x", padx=12, pady=(10, 2))
        StatusPill(head, finding.severity).pack(side="left", padx=(0, 10))
        ctk.CTkLabel(
            head, text=finding.title,
            font=ctk.CTkFont(size=13, weight="bold"),
            wraplength=680, justify="left",
        ).pack(side="left", anchor="w")

        if finding.detail:
            ctk.CTkLabel(
                card, text=finding.detail,
                font=ctk.CTkFont(size=12), wraplength=740, justify="left",
                text_color=("gray30", "gray75"),
            ).pack(fill="x", padx=14, pady=(2, 0), anchor="w")

        if finding.evidence:
            ev = finding.evidence.replace("\n", " | ")
            if len(ev) > 260:
                ev = ev[:260] + " …"
            ctk.CTkLabel(
                card, text=f"证据：{ev}",
                font=ctk.CTkFont(size=11), wraplength=740, justify="left",
                text_color=("gray45", "gray60"),
            ).pack(fill="x", padx=14, pady=(3, 0), anchor="w")

        if finding.remediation:
            ctk.CTkLabel(
                card, text=f"建议：{finding.remediation}",
                font=ctk.CTkFont(size=11), wraplength=740, justify="left",
                text_color="#0067C0",
            ).pack(fill="x", padx=14, pady=(3, 10), anchor="w")
        else:
            ctk.CTkFrame(card, height=6, fg_color="transparent").pack()

    return len(findings)
