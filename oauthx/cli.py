"""Command-line entry point for OAuthX."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .audit import audit_all
from .config import CONFIG
from .constants import SEVERITIES, sev_at_least
from .detect import FORMATS, load_subjects, read_input
from .export import EXPORTERS
from .fetch import fetch_metadata, well_known_url
from .menu import main_menu
from .parsing import parse_duration
from .report import render_report, render_rules
from .rules import RULES
from .samples import run_demo
from .ui import C, color, set_no_color


_EPILOG = """examples:
  OAuthX --demo                                   self-test (exit 3 if a detection is missed)
  OAuthX --metadata openid-configuration.json     audit provider metadata
  OAuthX --client keycloak-client.json            audit a client (format auto-detected)
  OAuthX --config application.yml --config settings.py
  OAuthX --uris redirect_uris.txt --env production
  OAuthX --requests captured.txt                  authorize/token request samples
  OAuthX --scan ./configs --format sarif -o oauthx.sarif
  OAuthX --fetch https://accounts.example.com --fail-on high
  OAuthX --list-rules
exit codes: 0 ok · 1 error · 2 --fail-on threshold hit · 3 self-test missed detection
"""

_SCAN_EXT = {".json", ".yml", ".yaml", ".properties", ".py", ".env", ".txt", ".conf", ".cfg", ".toml"}
_SCAN_HINT = re.compile(r"(?i)redirect_?uris?|client_?id|clientId|authorization_endpoint|"
                        r"OAUTH2_PROVIDER|spring\.security\.oauth2|oauth2:|replyUrls|"
                        r"response_type=|grant_type=|\.register\s*\(")

def scan_paths(root: str, max_files: int = 2000) -> List[Path]:
    base = Path(root).expanduser()
    if base.is_file():
        return [base]
    out: List[Path] = []
    if not base.is_dir():
        return out
    skip = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox"}
    for dp, dns, fns in os.walk(base):
        dns[:] = [d for d in dns if d not in skip]
        for fn in fns:
            p = Path(dp) / fn
            if p.suffix.lower() not in _SCAN_EXT and fn not in ("client_secrets.json",):
                continue
            try:
                if p.stat().st_size > 2 * 1024 * 1024:
                    continue
                head = p.read_text(encoding="utf-8", errors="replace")[:200000]
            except OSError:
                continue
            if _SCAN_HINT.search(head):
                out.append(p)
            if len(out) >= max_files:
                return out
    return sorted(out)

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OAuthX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OAuthX — offline OAuth 2.0 / OpenID Connect client & provider configuration auditor")
    src = parser.add_argument_group("inputs")
    src.add_argument("--config", metavar="FILE", action="append", default=[],
                     help="any config file (auto-detected; repeatable; '-' = stdin)")
    src.add_argument("--metadata", metavar="FILE", action="append", default=[],
                     help="Authorization Server metadata JSON (openid-configuration)")
    src.add_argument("--client", metavar="FILE", action="append", default=[],
                     help="client registration / Keycloak / Azure / Google JSON")
    src.add_argument("--uris", metavar="FILE", action="append", default=[],
                     help="redirect_uri list (one per line)")
    src.add_argument("--requests", metavar="FILE", action="append", default=[],
                     help="authorize / token request samples (URLs, raw HTTP, curl)")
    src.add_argument("--fetch", metavar="URL",
                     help="HTTPS GET issuer/.well-known/openid-configuration (only network use)")
    src.add_argument("--scan", metavar="DIR", nargs="?", const=".",
                     help="recursively find & audit OAuth configs under DIR (default .)")
    src.add_argument("--input-format", choices=FORMATS, default="auto",
                     help="force input format for --config/--client")
    pol = parser.add_argument_group("policy")
    pol.add_argument("--env", choices=["production", "staging", "development"],
                     help="deployment environment (loopback redirects allowed outside production)")
    pol.add_argument("--min-severity", choices=SEVERITIES[:-1], help="hide findings below this severity")
    pol.add_argument("--fail-on", choices=SEVERITIES[:-1], help="exit 2 if any finding ≥ this severity")
    pol.add_argument("--max-access-ttl", metavar="DUR", help="access token lifetime limit (e.g. 1h)")
    pol.add_argument("--max-refresh-ttl", metavar="DUR", help="refresh token lifetime limit (e.g. 30d)")
    pol.add_argument("--timeout", type=float, help="--fetch timeout in seconds")
    pol.add_argument("-k", "--insecure", action="store_true", help="do not verify TLS for --fetch")
    out = parser.add_argument_group("output")
    out.add_argument("--format", choices=list(EXPORTERS), help="report format (txt|md|json|csv|sarif)")
    out.add_argument("--json", action="store_true", help="shortcut for --format json")
    out.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    out.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    out.add_argument("-q", "--quiet", action="store_true", help="compact console output")
    out.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    misc = parser.add_argument_group("misc")
    misc.add_argument("--list-rules", action="store_true", help="print the rule catalog")
    misc.add_argument("--demo", action="store_true", help="run built-in self-test")
    misc.add_argument("--version", action="version", version=f"OAuthX {__version__}")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.env:
        CONFIG["environment"] = args.env
    if args.timeout is not None:
        if not 0.5 <= args.timeout <= 120:
            parser.error("--timeout must be between 0.5 and 120")
        CONFIG["fetch_timeout"] = args.timeout
    if args.insecure:
        CONFIG["verify_tls"] = False
    for opt, key in ((args.max_access_ttl, "max_access_ttl"), (args.max_refresh_ttl, "max_refresh_ttl")):
        if opt:
            v = parse_duration(opt)
            if v is None or v <= 0:
                parser.error("invalid duration: " + opt)
            CONFIG[key] = v
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    fmt = "json" if args.json else "sarif" if args.sarif else (args.format or "txt")

    if args.list_rules:
        if fmt == "json":
            return _emit(json.dumps(list(RULES.values()), indent=2), args.output)
        render_rules()
        return 0
    if args.demo:
        return run_demo(verbose=True)

    jobs: List[Tuple[str, str]] = []   # (path, format)
    for p in args.config:
        jobs.append((p, args.input_format))
    for p in args.metadata:
        jobs.append((p, "metadata"))
    for p in args.client:
        jobs.append((p, args.input_format))
    for p in args.uris:
        jobs.append((p, "uris"))
    for p in args.requests:
        jobs.append((p, "requests"))
    if args.scan:
        found = scan_paths(args.scan)
        if not found:
            print("[!] --scan found no OAuth-looking files under " + args.scan, file=sys.stderr)
        jobs += [(str(p), "auto") for p in found]
    if not jobs and not args.fetch:
        parser.print_help()
        return 0

    subjects: List[Dict[str, Any]] = []
    pfs: List[Dict[str, Any]] = []
    labels: List[str] = []
    for path, f in jobs:
        text, e = read_input(path)
        if e:
            print("[ERROR] " + e, file=sys.stderr)
            return 1
        s, pf = load_subjects(text or "", path, f)
        subjects += s; pfs += pf; labels.append(Path(path).name if path != "-" else "stdin")
    if args.fetch:
        print("[*] fetching " + well_known_url(args.fetch), file=sys.stderr)
        text, final, e = fetch_metadata(args.fetch)
        if e:
            print("[ERROR] fetch failed: " + e, file=sys.stderr)
            return 1
        s, pf = load_subjects(text or "", final, "metadata")
        for x in s:
            if x["kind"] == "provider":
                x["fetched_from"] = args.fetch if re.match(r"^https?://", args.fetch) else "https://" + args.fetch
        subjects += s; pfs += pf; labels.append(final)

    label = labels[0] if len(labels) == 1 else str(len(labels)) + " inputs"
    rep = audit_all(subjects, pfs, label)
    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt](rep, min_sev), args.output)
    else:
        render_report(rep, min_sev, verbose=not args.quiet, detail=not args.quiet)
    if args.fail_on:
        hits = [x for x in rep["findings"] if sev_at_least(x["severity"], args.fail_on)
                and x["category"] != "parse"]
        if hits:
            print(f"[FAIL] {len(hits)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            rc = 2
    return rc

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def main() -> None:
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)

if __name__ == "__main__":
    main()
