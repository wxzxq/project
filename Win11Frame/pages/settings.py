"""Settings / about page: theme information and read-only safety contract."""
from __future__ import annotations

import customtkinter as ctk

from ui.page import Page
from ui.widgets import Card, StatusPill


class SettingsPage(Page):
    def __init__(self, master, app=None):
        super().__init__(master, app)
        self.header("设置与说明", "外观、采集环境与安全边界")

        status = Card(self, title="运行环境")
        status.pack(fill="x", padx=24, pady=(18, 8))
        available = self.app.service.available if self.app else False
        self.pill = StatusPill(status, "OK" if available else "MEDIUM")
        self.pill.pack(anchor="w", padx=16, pady=(4, 2))
        ctk.CTkLabel(
            status,
            text=("PowerShell 采集可用 · 可读取补丁、注册表与防护配置"
                  if available else
                  "PowerShell 不可用或非 Windows 主机 · 系统类检查将跳过"),
            font=ctk.CTkFont(size=12), wraplength=720, justify="left",
            text_color=("gray40", "gray65"),
        ).pack(anchor="w", padx=16, pady=(0, 14))

        theme = Card(self, title="外观")
        theme.pack(fill="x", padx=24, pady=(8, 8))
        ctk.CTkLabel(
            theme, text="使用左下角「外观」下拉框切换：跟随系统 / 浅色 / 深色。",
            font=ctk.CTkFont(size=12), wraplength=720, justify="left",
            text_color=("gray40", "gray65"),
        ).pack(anchor="w", padx=16, pady=(4, 14))

        safe = Card(self, title="安全边界")
        safe.pack(fill="x", padx=24, pady=(8, 8))
        ctk.CTkLabel(
            safe,
            text=("· 所有检查均为只读：不会修改系统配置或文件\n"
                  "· 不读取账号密码、令牌等凭证信息\n"
                  "· 不联网上传任何数据，报告仅保存在本机\n"
                  "· 检测结果基于特征匹配，请结合人工复核，不构成完整性保证"),
            font=ctk.CTkFont(size=12), wraplength=720, justify="left",
            text_color=("gray40", "gray65"),
        ).pack(anchor="w", padx=16, pady=(4, 14))

        about = Card(self, title="关于")
        about.pack(fill="x", padx=24, pady=(8, 20))
        ctk.CTkLabel(
            about, text="RansomGuard GUI  v2.0  ·  Win11Frame 框架 + RansomGuard 检测引擎",
            font=ctk.CTkFont(size=12), wraplength=720, justify="left",
            text_color=("gray40", "gray65"),
        ).pack(anchor="w", padx=16, pady=(4, 14))

    def on_show(self) -> None:
        if self.app:
            self.app.set_status("设置页 · 只读安全边界说明")
