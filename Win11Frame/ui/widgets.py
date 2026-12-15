"""Reusable Fluent-style widgets for the framework."""
from __future__ import annotations

import customtkinter as ctk
from ui.theme import SEVERITY_COLORS


class Card(ctk.CTkFrame):
    """Raised container with rounded corners."""

    def __init__(self, master, title: str = "", **kwargs):
        kwargs.setdefault("corner_radius", 12)
        kwargs.setdefault("fg_color", ("gray90", "gray20"))
        kwargs.setdefault("border_width", 1)
        kwargs.setdefault("border_color", ("gray70", "gray30"))
        super().__init__(master, **kwargs)
        self._title = title
        if title:
            ctk.CTkLabel(self, text=title, font=ctk.CTkFont(size=14, weight="bold")).pack(
                anchor="w", padx=16, pady=(14, 6))

    @property
    def body(self) -> ctk.CTkFrame:
        return self


class MetricCard(ctk.CTkFrame):
    """Small metric tile: label on top, big value below."""

    def __init__(self, master, label: str, value: str, color: str | None = None, **kwargs):
        kwargs.setdefault("corner_radius", 10)
        kwargs.setdefault("fg_color", ("gray88", "gray23"))
        super().__init__(master, **kwargs)
        ctk.CTkLabel(self, text=label, font=ctk.CTkFont(size=12),
                     text_color=("gray40", "gray65")).pack(anchor="w", padx=14, pady=(12, 2))
        self.value_label = ctk.CTkLabel(
            self, text=value, font=ctk.CTkFont(size=22, weight="bold"),
            text_color=color or ctk.ThemeManager.theme["CTkLabel"]["text_color"])
        self.value_label.pack(anchor="w", padx=14, pady=(0, 12))

    def set(self, value: str, color: str | None = None) -> None:
        self.value_label.configure(text=value)
        if color:
            self.value_label.configure(text_color=color)


class StatusPill(ctk.CTkLabel):
    """Colored severity pill."""

    def __init__(self, master, severity: str, **kwargs):
        kwargs.setdefault("corner_radius", 10)
        kwargs.setdefault("fg_color", SEVERITY_COLORS.get(severity, "gray50"))
        kwargs.setdefault("text_color", "#FFFFFF")
        kwargs.setdefault("font", ctk.CTkFont(size=11, weight="bold"))
        super().__init__(master, text=severity, **kwargs)

    def set(self, severity: str) -> None:
        self.configure(text=severity,
                       fg_color=SEVERITY_COLORS.get(severity, "gray50"))


class NavButton(ctk.CTkButton):
    """Sidebar navigation item with active state."""

    def __init__(self, master, text: str, icon: str = "", command=None, **kwargs):
        kwargs.setdefault("height", 38)
        kwargs.setdefault("corner_radius", 8)
        kwargs.setdefault("fg_color", "transparent")
        kwargs.setdefault("hover_color", ("gray80", "gray30"))
        kwargs.setdefault("anchor", "w")
        kwargs.setdefault("font", ctk.CTkFont(size=13))
        label = f"{icon}  {text}" if icon else text
        super().__init__(master, text=label, command=command, **kwargs)
        self._base_text = label
        self._active = False

    def set_active(self, active: bool) -> None:
        self._active = active
        self.configure(fg_color=("gray75", "gray25") if active else "transparent",
                       font=ctk.CTkFont(size=13, weight="bold" if active else "normal"))
