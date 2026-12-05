"""Format detection and the load_subjects() dispatcher (+ input reading)."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .adapters import (adapt_authlib, adapt_azure_manifest, adapt_django,
                       adapt_google, adapt_keycloak_client, adapt_keycloak_realm,
                       adapt_registration, adapt_spring, parse_redirect_list,
                       parse_request_samples, _URL_RE)
from .model import new_provider
from .parsing import ParseResult, parse_properties, parse_simple_yaml, tolerant_json
from .rules import finding

FORMATS = ["auto", "metadata", "registration", "keycloak", "keycloak-realm", "azure", "google",
           "spring", "django", "authlib", "uris", "requests"]


def _looks_metadata(d: Dict[str, Any]) -> bool:
    return isinstance(d, dict) and ("authorization_endpoint" in d or "token_endpoint" in d) \
        and ("issuer" in d or "response_types_supported" in d or "jwks_uri" in d)

def detect_json_kind(d: Any) -> str:
    if isinstance(d, list):
        if d and all(isinstance(x, dict) for x in d):
            if all("clientId" in x for x in d):
                return "keycloak-list"
            return "registration-list"
        if d and all(isinstance(x, str) for x in d):
            return "uris"
        return "unknown"
    if not isinstance(d, dict):
        return "unknown"
    if _looks_metadata(d):
        return "metadata"
    if "realm" in d and isinstance(d.get("clients"), list):
        return "keycloak-realm"
    if "clientId" in d and ("redirectUris" in d or "publicClient" in d or "protocol" in d):
        return "keycloak"
    if "appId" in d or "replyUrlsWithType" in d or "oauth2AllowImplicitFlow" in d \
            or ("signInAudience" in d and ("web" in d or "spa" in d)):
        return "azure"
    if len(d) <= 2 and (isinstance(d.get("web"), dict) or isinstance(d.get("installed"), dict)):
        return "google"
    if any(k in d for k in ("redirect_uris", "grant_types", "token_endpoint_auth_method",
                            "client_id", "response_types", "client_secret")):
        return "registration"
    if isinstance(d.get("clients"), list):
        return "registration-list"
    for key in ("client", "registration", "metadata", "config"):
        if isinstance(d.get(key), dict):
            return "wrapped:" + key
    return "unknown"

def detect_text_kind(text: str) -> str:
    t = text
    if "OAUTH2_PROVIDER" in t or "oauth2_provider" in t:
        return "django"
    if re.search(r"spring\.security\.oauth2|^\s*spring:\s*$", t, re.M) or \
            re.search(r"^\s*oauth2:\s*$", t, re.M) and "registration:" in t:
        return "spring"
    if re.search(r"\.register\s*\(", t) and ("client_id" in t or "server_metadata_url" in t):
        return "authlib"
    if re.search(r"^[A-Z0-9_]+_CLIENT_ID\s*=", t, re.M):
        return "authlib"
    if re.search(r"response_type=|grant_type=", t):
        return "requests"
    if _URL_RE.search(t):
        return "uris"
    return "unknown"

def load_subjects(text: str, label: str = "input", fmt: str = "auto") -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Turn arbitrary input into canonical subjects. Returns (subjects, parse_findings)."""
    subs: List[Dict[str, Any]] = []
    pf: List[Dict[str, Any]] = []
    if not text or not text.strip():
        pf.append(finding("OAX-Z01", label, "", "Input is empty."))
        return subs, pf
    try:
        tk = detect_text_kind(text) if text.lstrip("\ufeff \t\r\n")[:1] not in ("{", "[") else "unknown"
        if fmt in ("spring", "django", "authlib", "uris", "requests"):
            kind = fmt
            pr = ParseResult(None, "text")
        elif fmt == "auto" and tk in ("spring", "django", "authlib", "requests"):
            kind = tk
            pr = ParseResult(None, "text")
        else:
            pr = tolerant_json(text)
            kind = detect_json_kind(pr.data) if pr.data is not None else detect_text_kind(text)
            if fmt != "auto" and pr.data is not None:
                kind = {"keycloak-realm": "keycloak-realm"}.get(fmt, fmt)
        if pr.partial and pr.data is not None:
            pf.append(finding("OAX-Z01", label, "; ".join(pr.notes),
                              "JSON was malformed; only partially recovered."))
        if kind.startswith("wrapped:"):
            inner = pr.data[kind.split(":", 1)[1]]
            kind = detect_json_kind(inner)
            pr.data = inner
        d = pr.data
        if kind == "metadata":
            p = new_provider(str(d.get("issuer") or label), "metadata")
            p["meta"] = d
            subs.append(p)
        elif kind == "registration":
            subs.append(adapt_registration(d, label if not d.get("client_name") else ""))
        elif kind == "registration-list":
            items = d if isinstance(d, list) else d.get("clients", [])
            for i, x in enumerate(items):
                if isinstance(x, dict):
                    k2 = detect_json_kind(x)
                    if k2 == "keycloak":
                        subs.append(adapt_keycloak_client(x))
                    elif k2 == "metadata":
                        p = new_provider(str(x.get("issuer") or label), "metadata"); p["meta"] = x
                        subs.append(p)
                    else:
                        subs.append(adapt_registration(x, label + "#" + str(i + 1)))
        elif kind == "keycloak":
            subs.append(adapt_keycloak_client(d))
        elif kind == "keycloak-list":
            subs += [adapt_keycloak_client(x) for x in d if isinstance(x, dict)]
        elif kind == "keycloak-realm":
            subs += adapt_keycloak_realm(d)
            if not subs:
                pf.append(finding("OAX-Z01", label, "", "Realm export contains no custom clients."))
        elif kind == "azure":
            subs.append(adapt_azure_manifest(d))
        elif kind == "google":
            subs.append(adapt_google(d))
        elif kind == "uris":
            if isinstance(d, list):
                text = "\n".join(str(x) for x in d)
            subs.append(parse_redirect_list(text))
        elif kind == "spring":
            flat = parse_properties(text) if re.search(r"^\s*spring\.", text, re.M) else parse_simple_yaml(text)
            subs += adapt_spring(flat)
            if not subs:
                pf.append(finding("OAX-Z01", label, "", "No Spring OAuth2 registrations found."))
        elif kind == "django":
            subs += adapt_django(text)
        elif kind == "authlib":
            subs += adapt_authlib(text)
            if not subs:
                pf.append(finding("OAX-Z01", label, "", "No Authlib register() calls found."))
        elif kind == "requests":
            rq = parse_request_samples(text)
            if rq["authorize"] or rq["token"]:
                rq["name"] = label
                subs.append(rq)
            else:
                pf.append(finding("OAX-Z01", label, "", "No authorize/token requests recognised."))
        else:
            pf.append(finding("OAX-Z01", label, text.strip()[:80],
                              "Format not recognised (try --format)."))
    except Exception as e:  # tolerant: never crash on hostile input
        pf.append(finding("OAX-Z01", label, type(e).__name__ + ": " + str(e)[:120],
                          "Parser error recovered."))
    for s in subs:
        s.setdefault("label", label)
    return subs, pf

def read_input(path: str) -> Tuple[Optional[str], Optional[str]]:
    """Read a file (or '-' for stdin). Returns (text, error)."""
    try:
        if path == "-":
            return sys.stdin.read(), None
        p = Path(path.strip().strip("'\"")).expanduser()
        if not p.is_file():
            return None, "file not found: " + str(p)
        if p.stat().st_size > 20 * 1024 * 1024:
            return None, "file too large (>20 MB): " + str(p)
        return p.read_text(encoding="utf-8", errors="replace"), None
    except OSError as e:
        return None, str(e)
