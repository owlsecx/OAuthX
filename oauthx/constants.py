"""Severity model, SARIF levels, categories and grade colours."""

from __future__ import annotations

from typing import Dict, List

from .ui import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_RANK: Dict[str, int] = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "pass": 0}

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 9, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "redirect": "Redirect URIs",
    "pkce":     "PKCE",
    "grant":    "Grant / Response Types",
    "secret":   "Client Credentials",
    "auth":     "Client Authentication",
    "scope":    "Scopes",
    "request":  "Request Parameters",
    "token":    "Token Lifetime & Rotation",
    "idtoken":  "ID Token Signing",
    "cors":     "CORS / Web Origins",
    "logout":   "Logout",
    "provider": "Provider Metadata",
    "parse":    "Parsing",
}

_GRADE_COLOR = {"A": C.GREEN + C.BOLD, "B": C.GREEN, "C": C.YELLOW, "D": C.ORANGE,
                "E": C.RED, "F": C.RED + C.BOLD}


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))


def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
