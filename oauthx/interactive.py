"""Menu actions — one function per interactive module."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __author__, __version__, __website__
from .adapters import parse_redirect_list
from .audit import audit_all
from .config import CONFIG, _APP_DIR, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .constants import (CATEGORIES, SEVERITIES, _SEV_COLOR, _SEV_PENALTY,
                        _SEV_RANK, sev_label)
from .detect import FORMATS, load_subjects, read_input
from .fetch import fetch_metadata, well_known_url
from .parsing import parse_duration
from .report import render_findings, render_report, render_rules
from .rules import RULES
from .samples import SAMPLES, run_demo
from .save import _write_file, offer_export
from .ui import (ask, color, confirm, err, hint, info, ok, print_header,
                 section, spinner_run, table, warn, wrap_print, C)


_LAST: Dict[str, Any] = {"report": None}

def read_paste(prompt: str = "Paste content, finish with a line containing only 'EOF'") -> str:
    info(prompt)
    lines: List[str] = []
    while True:
        try:
            ln = input()
        except EOFError:
            break
        if ln.strip() == "EOF":
            break
        lines.append(ln)
        if len(lines) > 50000:
            warn("Paste truncated at 50 000 lines.")
            break
    return "\n".join(lines)

def _get_text(kind_hint: str) -> Tuple[Optional[str], str]:
    print(f"  {color('[1]', C.GREEN)}  Load from file")
    print(f"  {color('[2]', C.GREEN)}  Paste")
    ch = ask("Source", "1")
    if ch == "2":
        return read_paste(), "pasted-" + kind_hint
    p = ask("File path")
    if not p:
        err("No path given."); return None, ""
    text, e = read_input(p)
    if e:
        err(e); return None, ""
    return text, p

def _run_and_show(text: str, label: str, fmt: str = "auto") -> None:
    subs, pf = load_subjects(text, label, fmt)
    rep = spinner_run(audit_all, subs, pf, label, label="auditing")
    _LAST["report"] = rep
    render_report(rep, CONFIG.get("min_severity", "info"), verbose=True)
    offer_export(rep, CONFIG.get("min_severity", "info"))

def module_auto() -> None:
    print_header("Auto-detect & Audit")
    hint("Accepts metadata, client JSON, Keycloak/Azure/Google JSON, Spring/Django/Authlib, URIs, requests.")
    text, label = _get_text("auto")
    if text is None:
        return
    _run_and_show(text, label)

def module_metadata() -> None:
    print_header("Authorization Server Metadata Audit")
    hint("Paste /.well-known/openid-configuration or oauth-authorization-server JSON.")
    text, label = _get_text("metadata")
    if text is None:
        return
    _run_and_show(text, label, "metadata")

def module_client() -> None:
    print_header("Client Registration Audit")
    print(f"  {color('[1]', C.GREEN)}  Auto-detect")
    opts = ["registration", "keycloak", "keycloak-realm", "azure", "google", "spring", "django", "authlib"]
    for i, o in enumerate(opts, 2):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {o}")
    ch = ask("Format", "1")
    fmt = "auto"
    if ch.isdigit() and 2 <= int(ch) <= len(opts) + 1:
        fmt = opts[int(ch) - 2]
    text, label = _get_text(fmt)
    if text is None:
        return
    _run_and_show(text, label, fmt)

def module_redirects() -> None:
    print_header("Redirect URI Analyzer")
    hint("One URI per line. Type 'EOF' on its own line to finish.")
    text = read_paste()
    env = ask("Environment (production/development)", CONFIG.get("environment", "production"))
    app = ask("App type (web/spa/native/unknown)", "unknown").lower()
    c = parse_redirect_list(text)
    c["environment"] = env
    if app in ("web", "spa", "native"):
        c["app_type"] = app
        c["client_type"] = "confidential" if app == "web" else "public"
    rep = audit_all([c], [], "redirect-uris")
    _LAST["report"] = rep
    section("URI Verdicts")
    rows = []
    for u in c["redirect_uris"]:
        hits = [x for x in rep["findings"] if x["evidence"].startswith(u) or u in x["evidence"]]
        worst = max(hits, key=lambda x: _SEV_RANK[x["severity"]]) if hits else None
        rows.append([u[:60], sev_label(worst["severity"]) if worst else sev_label("pass"),
                     worst["rule"] if worst else "-"])
    table(["redirect_uri", "Verdict", "Rule"], rows, max_col=62)
    render_findings(rep["findings"])
    offer_export(rep)

def module_requests() -> None:
    print_header("Authorize / Token Request Analyzer")
    hint("Paste authorize URLs, raw HTTP requests or curl commands.")
    text, label = _get_text("requests")
    if text is None:
        return
    _run_and_show(text, label, "requests")

def module_fetch() -> None:
    print_header("Fetch Well-Known Metadata (network)")
    warn("This option performs a single HTTPS GET to the discovery document.")
    url = ask("Issuer or discovery URL")
    if not url:
        return
    text, final, e = spinner_run(fetch_metadata, url, label="fetching")
    if e:
        err(e); return
    ok("Fetched " + final + " (" + str(len(text or "")) + " bytes)")
    subs, pf = load_subjects(text or "", final, "metadata")
    for s in subs:
        if s["kind"] == "provider":
            s["fetched_from"] = url if re.match(r"^https?://", url) else "https://" + url
    rep = audit_all(subs, pf, final)
    _LAST["report"] = rep
    render_report(rep, CONFIG.get("min_severity", "info"))
    offer_export(rep)

def module_samples() -> None:
    print_header("Sample Library")
    keys = list(SAMPLES)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k:<34} {color(SAMPLES[k][0], C.DIM)}")
    ch = ask("Audit sample #")
    if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
        err("Invalid choice."); return
    k = keys[int(ch) - 1]
    fmt, text = SAMPLES[k]
    section("Sample content")
    for ln in text.splitlines()[:30]:
        print("  │ " + color(ln, C.DIM))
    _run_and_show(text, k, fmt if fmt in FORMATS else "auto")
    if confirm("Write sample to " + str(Path(CONFIG.get("save_dir", str(_APP_DIR))).expanduser()) + "?"):
        _write_file(Path(CONFIG.get("save_dir", str(_APP_DIR))).expanduser() / k, text)

def module_last() -> None:
    rep = _LAST.get("report")
    if not rep:
        warn("No audit has been run in this session yet."); return
    render_report(rep, CONFIG.get("min_severity", "info"))
    offer_export(rep)

def module_rules() -> None:
    render_rules()
    print()
    rid = ask("Show rule details (ID, blank to skip)").upper()
    if rid and rid in RULES:
        r = RULES[rid]
        section(rid + " — " + r["title"])
        print("  │ " + sev_label(r["severity"]) + "  " + CATEGORIES.get(r["category"], ""))
        wrap_print("why: " + r["desc"], indent=4)
        wrap_print("fix: " + r["fix"], indent=4, clr=C.GREEN)
        wrap_print("ref: " + ", ".join(r["refs"]) + " │ " + r["cwe"], indent=4, clr=C.BLUE)
    elif rid:
        err("Unknown rule " + rid)

def module_demo() -> None:
    run_demo(True)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "verify_tls" and not CONFIG[k]:
                warn("TLS verification disabled — use only for lab/internal targets.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 1 <= nv <= 120:
                        raise ValueError("timeout must be 1–120s")
                elif isinstance(cur, int):
                    nv = parse_duration(v)
                    if nv is None or nv < 60:
                        raise ValueError("duration must be ≥ 60 seconds (e.g. 3600, 1h, 30d)")
                elif k == "min_severity":
                    if v.lower() not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v.lower()
                elif k == "environment":
                    if v.lower() not in ("production", "staging", "development"):
                        raise ValueError("production | staging | development")
                    nv = v.lower()
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OAuthX")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model (penalty per finding)")
    for s in SEVERITIES[:-1]:
        print(f"  │ {s:<10} {color('■' * max(1, _SEV_PENALTY[s] // 2), _SEV_COLOR[s])} {_SEV_PENALTY[s]}")
    print()
    hint("Any critical finding caps the score at 39 (grade E).")
    hint("OAuthX is read-only and offline; the network is used only for --fetch / menu option 7.")
    hint("References: RFC 9700 (OAuth 2.0 Security BCP), RFC 6819, RFC 7636, RFC 8252, OIDC Core.")
