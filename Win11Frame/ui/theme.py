"""Win11 Fluent theme tokens and helpers."""
from __future__ import annotations

import customtkinter as ctk

# Fluent-like accent palette (Windows 11 default blue family)
ACCENTS = {
    "blue": "#0067C0",
    "teal": "#0F6CBD",
    "green": "#107C10",
    "amber": "#B8860B",
    "red": "#C42B1C",
    "purple": "#7B68AE",
}

SEVERITY_COLORS = {
    "CRITICAL": "#C42B1C",
    "HIGH": "#D13438",
    "MEDIUM": "#CA5010",
    "LOW": "#0067C0",
    "OK": "#107C10",
    "INFO": "#616161",
}


def apply_appearance(mode: str = "system", accent: str = "blue") -> None:
    """mode: 'light' | 'dark' | 'system'."""
    ctk.set_appearance_mode(mode)
    ctk.set_default_color_theme("blue")


def accent_color(name: str) -> str:
    return ACCENTS.get(name, ACCENTS["blue"])
