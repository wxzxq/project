"""Base class for framework pages."""
from __future__ import annotations

import customtkinter as ctk


class Page(ctk.CTkFrame):
    """All content pages inherit from this.

    Subclasses build their UI in __init__ and optionally implement on_show()
    which is called every time the page becomes visible.
    """

    title = "页面"

    def __init__(self, master, app=None, **kwargs):
        kwargs.setdefault("corner_radius", 0)
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)
        self.app = app

    def on_show(self) -> None:
        """Hook: called when this page is selected in the sidebar."""
        pass

    def header(self, text: str, subtitle: str = "") -> ctk.CTkLabel:
        ctk.CTkLabel(self, text=text,
                     font=ctk.CTkFont(size=20, weight="bold")).pack(
            anchor="w", padx=24, pady=(22, 0))
        if subtitle:
            lbl = ctk.CTkLabel(self, text=subtitle, font=ctk.CTkFont(size=12),
                               text_color=("gray40", "gray65"))
            lbl.pack(anchor="w", padx=24, pady=(4, 0))
            return lbl
        return None
