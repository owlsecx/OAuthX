"""Canonical client / provider / request models and type inference."""

from __future__ import annotations

import re
from typing import Any, Dict, List

from .parsing import as_list


def new_client(name: str = "client", source: str = "generic") -> Dict[str, Any]:
    return {
        "kind": "client", "name": name, "source": source, "client_id": "",
        "client_type": "unknown",      # public | confidential | unknown
        "app_type": "unknown",         # web | spa | native | service | unknown
        "redirect_uris": [], "post_logout_redirect_uris": [], "web_origins": [],
        "grant_types": [], "response_types": [], "scopes": [],
        "token_endpoint_auth_method": None, "has_secret": False, "secret_value": None,
        "secret_expires": None,        # None=unknown, 0=never, >0 epoch/seconds
        "pkce_required": None, "pkce_method": None,
        "id_token_alg": None,
        "access_ttl": None, "refresh_ttl": None, "refresh_rotation": None,
        "full_scope": None, "service_account": None, "device_grant": None,
        "sender_constrained": None, "environment": None, "notes": [],
    }

def new_provider(name: str = "provider", source: str = "metadata") -> Dict[str, Any]:
    return {"kind": "provider", "name": name, "source": source, "meta": {},
            "fetched_from": None, "notes": []}

def new_requests(name: str = "requests") -> Dict[str, Any]:
    return {"kind": "requests", "name": name, "source": "request-samples",
            "authorize": [], "token": [], "notes": []}

def _add_uris(lst: List[str], vals: Any) -> None:
    for u in as_list(vals):
        if u not in lst:
            lst.append(u)

def _add_grants(c: Dict[str, Any], *grants: str) -> None:
    for g in grants:
        if g and g not in c["grant_types"]:
            c["grant_types"].append(g)

def _infer_client_type(c: Dict[str, Any]) -> None:
    """Fill client_type / app_type heuristically when not explicit."""
    m = (c.get("token_endpoint_auth_method") or "").lower()
    if c["client_type"] == "unknown":
        if m == "none":
            c["client_type"] = "public"
        elif m in ("client_secret_basic", "client_secret_post", "client_secret_jwt",
                   "private_key_jwt", "tls_client_auth", "self_signed_tls_client_auth"):
            c["client_type"] = "confidential"
        elif c["app_type"] in ("spa", "native"):
            c["client_type"] = "public"
        elif c["has_secret"]:
            c["client_type"] = "confidential"
    if c["app_type"] == "unknown":
        uris = c["redirect_uris"]
        if any(re.match(r"^[a-z][a-z0-9+.\-]*:", u, re.I) and not u.lower().startswith(("http:", "https:"))
               for u in uris):
            c["app_type"] = "native"
        elif "client_credentials" in c["grant_types"] and not uris:
            c["app_type"] = "service"
        elif uris:
            c["app_type"] = "web"
