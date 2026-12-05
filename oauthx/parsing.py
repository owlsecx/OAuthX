"""Tolerant loaders and coercion helpers.

Parses JSON (with BOM, comments, trailing commas, single quotes, fragments and
truncation repair), simple YAML and Java .properties/.env files, plus duration,
list and boolean coercion used across the adapters.
"""

from __future__ import annotations

import ast
import json
import re
from typing import Any, Dict, List, Optional, Tuple


class ParseResult:
    """Container returned by the tolerant loaders."""
    def __init__(self, data: Any = None, fmt: str = "unknown", notes: Optional[List[str]] = None,
                 partial: bool = False) -> None:
        self.data = data
        self.fmt = fmt
        self.notes = notes or []
        self.partial = partial

    def __repr__(self) -> str:
        return "ParseResult(fmt=" + self.fmt + ", partial=" + str(self.partial) + ")"


def _strip_json_comments(text: str) -> str:
    """Remove // and /* */ comments outside of string literals."""
    out: List[str] = []
    i, n = 0, len(text)
    in_str: Optional[str] = None
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1]); i += 2; continue
            if ch == in_str:
                in_str = None
            i += 1; continue
        if ch in ('"', "'"):
            in_str = ch; out.append(ch); i += 1; continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if ch == "#" and (not out or out[-1] in "\n\r\t "):
            # hash comment at line start / after whitespace (YAML-ish JSON exports)
            line_start = "".join(out).rstrip(" \t").endswith("\n") or not out
            if line_start:
                j = text.find("\n", i)
                i = n if j < 0 else j
                continue
        out.append(ch); i += 1
    return "".join(out)

_TRAILING_COMMA_RE = re.compile(r",(\s*[}\]])")

def _repair_json(text: str) -> str:
    t = text.lstrip("\ufeff").strip()
    t = _strip_json_comments(t)
    t = _TRAILING_COMMA_RE.sub(r"\1", t)
    return t

def _extract_json_block(text: str) -> Optional[str]:
    """Find the first balanced {...} or [...] block in arbitrary text."""
    starts = [i for i in (text.find("{"), text.find("[")) if i >= 0]
    if not starts:
        return None
    start = min(starts)
    opener = text[start]
    closer = "}" if opener == "{" else "]"
    depth = 0
    in_str: Optional[str] = None
    esc = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = None
            continue
        if ch == '"':
            in_str = ch
        elif ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return text[start:]

def _balance_brackets(text: str) -> str:
    """Append missing closing brackets to a truncated JSON document."""
    stack: List[str] = []
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            stack.append("}" if ch == "{" else "]")
        elif ch in "}]" and stack:
            stack.pop()
    tail = '"' if in_str else ""
    body = (text + tail).rstrip().rstrip(",")
    return body + "".join(reversed(stack))

def tolerant_json(text: str) -> ParseResult:
    """Parse JSON as leniently as possible. Never raises."""
    if not isinstance(text, str):
        try:
            text = text.decode("utf-8", "replace")  # type: ignore[attr-defined]
        except Exception:
            return ParseResult(None, "unknown", ["input is not text"], True)
    raw = text.lstrip("\ufeff").strip()
    if not raw:
        return ParseResult(None, "empty", ["empty input"], True)
    try:
        return ParseResult(json.loads(raw), "json")
    except (ValueError, RecursionError):
        pass
    notes: List[str] = []
    fixed = _repair_json(raw)
    try:
        d = json.loads(fixed)
        notes.append("repaired JSON (comments / trailing commas removed)")
        return ParseResult(d, "json", notes)
    except (ValueError, RecursionError):
        pass
    block = _extract_json_block(fixed)
    if block:
        for cand in (block, _balance_brackets(block)):
            try:
                d = json.loads(cand)
                notes.append("extracted embedded JSON block")
                return ParseResult(d, "json", notes, partial=cand is not block)
            except (ValueError, RecursionError):
                pass
            try:
                d = ast.literal_eval(cand.replace("true", "True").replace("false", "False")
                                     .replace("null", "None"))
                if isinstance(d, (dict, list)):
                    notes.append("parsed Python-literal style mapping")
                    return ParseResult(d, "json", notes, partial=True)
            except (ValueError, SyntaxError, MemoryError, RecursionError, TypeError):
                pass
    return ParseResult(None, "unknown", ["not JSON"], True)

def _scalar(v: str) -> Any:
    s = v.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        return s[1:-1]
    low = s.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~", ""):
        return None
    if re.fullmatch(r"-?\d+", s):
        try:
            return int(s)
        except ValueError:
            return s
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_scalar(x) for x in _split_csv_respecting_quotes(inner)]
    return s

def _split_csv_respecting_quotes(s: str) -> List[str]:
    out: List[str] = []
    cur: List[str] = []
    q: Optional[str] = None
    for ch in s:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch; cur.append(ch)
        elif ch == ",":
            out.append("".join(cur)); cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur))
    return [x.strip() for x in out if x.strip()]

def parse_properties(text: str) -> Dict[str, Any]:
    """Parse Java .properties / .env style key=value lines into a flat dict."""
    out: Dict[str, Any] = {}
    for line in text.splitlines():
        ln = line.strip()
        if not ln or ln.startswith(("#", "!", ";", "//")):
            continue
        m = re.match(r"^(?:export\s+)?([A-Za-z0-9_.\-\[\]]+)\s*[=:]\s*(.*)$", ln)
        if not m:
            continue
        out[m.group(1)] = _scalar(m.group(2))
    return out

def parse_simple_yaml(text: str) -> Dict[str, Any]:
    """Flatten a (simple) YAML document into dotted keys. Lists become Python lists.

    Supports mappings, '- item' sequences, inline [a, b] lists, quoted scalars
    and comments. Anchors / multi-docs / block scalars are skipped gracefully.
    """
    flat: Dict[str, Any] = {}
    stack: List[Tuple[int, str]] = []
    last_key: Optional[str] = None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#") or raw.strip() in ("---", "..."):
            continue
        line = re.sub(r"\s+#.*$", "", raw.rstrip())
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if body.startswith("- "):
            item = _scalar(body[2:])
            if last_key is not None:
                cur = flat.get(last_key)
                if not isinstance(cur, list):
                    cur = []
                cur.append(item)
                flat[last_key] = cur
            continue
        m = re.match(r"^([^:]+?)\s*:\s*(.*)$", body)
        if not m:
            continue
        key, val = m.group(1).strip().strip("\"'"), m.group(2)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        full = ".".join([s[1] for s in stack] + [key])
        if val.strip() in ("", "|", ">", "|-", ">-"):
            stack.append((indent, key))
            last_key = full
            if val.strip() == "":
                flat.setdefault(full, None)
        else:
            flat[full] = _scalar(val)
            last_key = full
    # drop placeholder None parents that gained children
    for k in [k for k, v in flat.items() if v is None]:
        if any(o.startswith(k + ".") for o in flat):
            del flat[k]
    return flat

def parse_duration(v: Any) -> Optional[int]:
    """Convert a duration (int seconds, '15m', '1h', 'PT1H30M', '3600s', '7d') to seconds."""
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return int(v)
    s = str(v).strip().strip("\"'")
    if not s:
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    m = re.fullmatch(r"(?i)P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?", s)
    if m and any(m.groups()):
        d, h, mi, se = m.groups()
        return int(d or 0) * 86400 + int(h or 0) * 3600 + int(mi or 0) * 60 + int(float(se or 0))
    m = re.fullmatch(r"(?i)(\d+(?:\.\d+)?)\s*(ms|s|sec|secs|seconds?|m|min|mins|minutes?|"
                     r"h|hr|hrs|hours?|d|days?|w|weeks?)", s)
    if m:
        n = float(m.group(1))
        u = m.group(2).lower()
        if u == "ms":
            return int(n / 1000)
        if u.startswith("s"):
            return int(n)
        if u.startswith("m"):
            return int(n * 60)
        if u.startswith("h"):
            return int(n * 3600)
        if u.startswith("d"):
            return int(n * 86400)
        if u.startswith("w"):
            return int(n * 604800)
    m = re.fullmatch(r"(?i)timedelta\((.*)\)", s)
    if m:
        total = 0
        for k, val in re.findall(r"(\w+)\s*=\s*(\d+)", m.group(1)):
            mult = {"seconds": 1, "minutes": 60, "hours": 3600, "days": 86400, "weeks": 604800}.get(k, 0)
            total += int(val) * mult
        return total or None
    return None

def human_secs(n: Optional[int]) -> str:
    if n is None:
        return "unset"
    if n <= 0:
        return "never expires" if n == 0 or n < 0 else str(n)
    for div, unit in ((86400, "d"), (3600, "h"), (60, "m")):
        if n >= div and n % div == 0:
            return str(n // div) + unit
    if n >= 3600:
        return str(round(n / 3600, 1)) + "h"
    return str(n) + "s"

def as_list(v: Any) -> List[str]:
    """Coerce scalar / list / delimited string into a list of strings."""
    if v is None:
        return []
    if isinstance(v, (list, tuple, set)):
        out: List[str] = []
        for x in v:
            if isinstance(x, dict):
                u = x.get("url") or x.get("uri") or x.get("value")
                if u:
                    out.append(str(u))
            elif x is not None:
                out.append(str(x).strip())
        return [x for x in out if x]
    if isinstance(v, dict):
        return [str(k) for k in v]
    s = str(v).strip()
    if not s:
        return []
    if "##" in s:
        return [x.strip() for x in s.split("##") if x.strip()]
    return [x for x in re.split(r"[\s,]+", s) if x]

def truthy(v: Any) -> Optional[bool]:
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    s = str(v).strip().lower()
    if s in ("true", "yes", "on", "1", "enabled", "required"):
        return True
    if s in ("false", "no", "off", "0", "disabled", ""):
        return False
    return None

def dget(d: Any, *keys: str, default: Any = None) -> Any:
    """Case-insensitive lookup of the first present key in a dict."""
    if not isinstance(d, dict):
        return default
    low = {str(k).lower(): k for k in d}
    for k in keys:
        if k in d:
            return d[k]
        lk = k.lower()
        if lk in low:
            return d[low[lk]]
    return default

def dpath(d: Any, path: str, default: Any = None) -> Any:
    cur = d
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur
