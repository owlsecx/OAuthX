"""Terminal rendering of an audit report and the rule catalogue."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .audit import filter_findings
from .constants import (CATEGORIES, SEVERITIES, _GRADE_COLOR, _SEV_COLOR,
                        _SEV_RANK, sev_label)
from .parsing import human_secs
from .rules import RULES
from .ui import C, color, info, ok, print_header, section, table, wrap_print


def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0, min(100, score)) / 100))
    clr = C.GREEN if score >= 75 else C.YELLOW if score >= 45 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_subjects(rep: Dict[str, Any]) -> None:
    section("Audited Subjects")
    rows = []
    for s in rep["subjects"]:
        g = s["grade"]
        rows.append([str(s["name"])[:34], str(s["kind"]), str(s["source"]),
                     str(s.get("client_type") or "-") + "/" + str(s.get("app_type") or "-"),
                     color(g, _GRADE_COLOR.get(g, C.WHITE)) + " " + str(s["score"]),
                     str(s["count"])])
    if rows:
        table(["Name", "Kind", "Source", "Type", "Grade", "Findings"], rows)
    else:
        info("No subjects recognised.")

def render_subject_detail(s: Dict[str, Any]) -> None:
    sm = s.get("summary") or {}
    print(f"  │ {color(str(s['name']), C.BOLD + C.WHITE)}  {color('(' + str(s['source']) + ')', C.DIM)}")
    for k, v in sm.items():
        if v in (None, [], ""):
            continue
        if isinstance(v, list):
            v = ", ".join(str(x) for x in v[:8]) + (" …" if len(v) > 8 else "")
        if k in ("access_ttl", "refresh_ttl") and isinstance(v, int):
            v = human_secs(v)
        print(f"  │   {color(k + ':', C.DIM):<32} {str(v)[:90]}")

def render_findings(fs: List[Dict[str, Any]], verbose: bool = True) -> None:
    section("Findings (" + str(len(fs)) + ")")
    if not fs:
        ok("No findings at or above the selected severity.")
        return
    cur = None
    for x in fs:
        if x["category"] != cur:
            cur = x["category"]
            print(f"  │\n  ├─ {color(CATEGORIES.get(cur, cur), C.CYAN + C.BOLD)}")
        print(f"  │ {sev_label(x['severity'])} {color(x['rule'], C.MAGENTA)}  "
              f"{color(x['title'], C.WHITE)}")
        print(f"  │      {color('subject :', C.DIM)} {x['subject']}")
        if x["evidence"]:
            print(f"  │      {color('evidence:', C.DIM)} {x['evidence'][:110]}")
        if verbose:
            if x["detail"]:
                wrap_print("why: " + x["detail"], indent=8)
            wrap_print("fix: " + x["fix"], indent=8, clr=C.GREEN)
            refs = ", ".join(x["refs"]) + ("  │  " + x["cwe"] if x["cwe"] else "")
            wrap_print("ref: " + refs, indent=8, clr=C.BLUE)

def render_score(rep: Dict[str, Any]) -> None:
    section("Overall Posture")
    g = rep["grade"]
    print(f"  │ Grade : {color(' ' + g + ' ', _GRADE_COLOR.get(g, C.WHITE) + C.BOLD)}   "
          f"Score : {score_bar(rep['score'])} {rep['score']}/100")
    cs = rep["counts"]
    parts = []
    for s in SEVERITIES[:-1]:
        parts.append(color(s + "=" + str(cs.get(s, 0)), _SEV_COLOR[s]))
    print("  │ " + "  ".join(parts))
    print(f"  │ {color('environment:', C.DIM)} {rep['environment']}   "
          f"{color('fingerprint:', C.DIM)} {rep['fingerprint']}")

def render_report(rep: Dict[str, Any], min_sev: str = "info", verbose: bool = True,
                  detail: bool = True) -> None:
    print_header("OAuthX Audit — " + str(rep.get("label", "")))
    render_subjects(rep)
    if detail:
        section("Parsed Configuration")
        subs = rep.get("subjects", [])
        for s in subs[:20]:
            render_subject_detail(s)
        if len(subs) > 20:
            info(str(len(subs) - 20) + " more subjects not shown")
    render_findings(filter_findings(rep, min_sev), verbose)
    render_score(rep)
    top = top_actions(rep)
    if top:
        section("Top Priority Fixes")
        for i, x in enumerate(top, 1):
            print(f"  │ {i}. {sev_label(x['severity'])} {x['title']}  {color('(' + x['subject'] + ')', C.DIM)}")

def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen = set()
    out: List[Dict[str, Any]] = []
    for x in rep["findings"]:
        if x["severity"] in ("info", "pass") or x["rule"] in seen:
            continue
        seen.add(x["rule"])
        out.append(x)
        if len(out) >= n:
            break
    return out

def render_rules(category: Optional[str] = None) -> None:
    print_header("OAuthX Rule Catalog (" + str(len(RULES)) + " rules)")
    rows = []
    for r in RULES.values():
        if category and r["category"] != category:
            continue
        rows.append([color(r["id"], C.MAGENTA), sev_label(r["severity"]), CATEGORIES.get(r["category"], ""),
                     r["title"], r["cwe"]])
    table(["ID", "Severity", "Category", "Title", "CWE"], rows, max_col=58)
