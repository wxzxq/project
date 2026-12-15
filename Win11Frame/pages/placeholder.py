"""Generic placeholder page, used for features not yet implemented."""
from __future__ import annotations

import customtkinter as ctk
from ui.page import Page
from ui.widgets import Card


class PlaceholderPage(Page):
    def __init__(self, master, app=None, title: str = "页面", icon: str = "",
                 description: str = ""):
        super().__init__(master, app)
        self.title = title
        self.header(f"{icon}  {title}".strip(), description or "此页面为框架占位，可替换为你的业务实现")
        card = Card(self, title="在此构建你的内容")
        card.pack(fill="both", expand=True, padx=24, pady=(18, 20))
        ctk.CTkLabel(
            card,
            text=("继承 ui.page.Page 创建新页面，\n"
                  "在 app.py 的 PAGES 列表中注册即可出现在侧边栏。"),
            font=ctk.CTkFont(size=13), justify="left",
            text_color=("gray40", "gray65"),
        ).pack(padx=20, pady=20, anchor="nw")

    def on_show(self):
        if self.app:
            self.app.set_status(f"{self.title} 页面")
