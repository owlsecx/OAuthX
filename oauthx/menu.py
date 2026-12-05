"""The interactive main menu."""

from __future__ import annotations

import sys
import time
from typing import Callable, Dict

from . import __website__
from . import ui
from .interactive import (module_about, module_auto, module_client,
                          module_demo, module_fetch, module_last,
                          module_metadata, module_redirects, module_requests,
                          module_rules, module_samples, module_settings)
from .ui import C, banner, clear, color, err, pause, terminal_width, warn


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Auto Audit",          "detect format & audit any input"),
    ("2",  C.GREEN,   "Provider Metadata",   "openid-configuration / RFC 8414"),
    ("3",  C.GREEN,   "Client Registration", "RFC 7591, Keycloak, Azure, Google ..."),
    ("4",  C.CYAN,    "Redirect URIs",       "analyze a redirect_uri list"),
    ("5",  C.CYAN,    "Request Samples",     "authorize URLs / token requests"),
    ("6",  C.CYAN,    "Sample Library",      "audit built-in example configs"),
    ("7",  C.MAGENTA, "Fetch Well-Known",    "optional HTTPS metadata fetch"),
    ("8",  C.MAGENTA, "Last Report",         "re-display / export last audit"),
    ("9",  C.BLUE,    "Rule Catalog",        "rules, RFC 9700 / CWE mapping"),
    ("10", C.BLUE,    "Self-Test",           "run the --demo detection test"),
    ("S",  C.YELLOW,  "Settings",            "environment, TTL limits, save dir ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_auto,
    "2":  module_metadata,
    "3":  module_client,
    "4":  module_redirects,
    "5":  module_requests,
    "6":  module_samples,
    "7":  module_fetch,
    "8":  module_last,
    "9":  module_rules,
    "10": module_demo,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
