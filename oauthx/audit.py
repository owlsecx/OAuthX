"""Audit orchestration: dedupe, score, aggregate across subjects."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .checks import audit_client, audit_provider, audit_requests
from .config import CONFIG
from .constants import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .ui import stamp


def _dedupe(fs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    out: List[Dict[str, Any]] = []
    for x in fs:
        key = (x["rule"], x["subject"], x["evidence"])
        if key in seen:
            continue
        seen.add(key)
        out.append(x)
    return out

def audit_subject(s: Dict[str, Any]) -> List[Dict[str, Any]]:
    k = s.get("kind")
    if k == "provider":
        return audit_provider(s)
    if k == "requests":
        return audit_requests(s)
    return audit_client(s)

def score_findings(fs: List[Dict[str, Any]]) -> Tuple[int, str]:
    pen = sum(_SEV_PENALTY.get(x["severity"], 0) for x in fs)
    score = max(0, 100 - pen)
    if any(x["severity"] == "critical" for x in fs):
        score = min(score, 39)
    for thr, g in ((90, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= thr:
            return score, g
    return score, "F"


def audit_all(subjects: List[Dict[str, Any]], parse_findings: Optional[List[Dict[str, Any]]] = None,
              label: str = "audit") -> Dict[str, Any]:
    allf: List[Dict[str, Any]] = list(parse_findings or [])
    per: List[Dict[str, Any]] = []
    for s in subjects:
        fs = _dedupe(audit_subject(s))
        sc, gr = score_findings(fs)
        per.append({"name": s.get("name"), "kind": s.get("kind"), "source": s.get("source"),
                    "client_type": s.get("client_type"), "app_type": s.get("app_type"),
                    "score": sc, "grade": gr, "count": len(fs), "summary": subject_summary(s)})
        allf += fs
    allf = _dedupe(allf)
    allf.sort(key=lambda x: (-_SEV_RANK.get(x["severity"], 0), x["rule"], x["subject"]))
    sc, gr = score_findings([x for x in allf if x["category"] != "parse"])
    counts = {s: 0 for s in SEVERITIES}
    for x in allf:
        counts[x["severity"]] = counts.get(x["severity"], 0) + 1
    return {"tool": "OAuthX", "version": __version__, "generated": stamp(), "label": label,
            "environment": CONFIG.get("environment", "production"),
            "subjects": per, "findings": allf, "counts": counts, "score": sc, "grade": gr,
            "fingerprint": hashlib.sha256(json.dumps([(x["rule"], x["subject"], x["evidence"])
                                                      for x in allf]).encode()).hexdigest()[:16]}

def subject_summary(s: Dict[str, Any]) -> Dict[str, Any]:
    if s.get("kind") == "provider":
        m = s.get("meta") or {}
        return {"issuer": m.get("issuer"), "response_types": m.get("response_types_supported"),
                "grant_types": m.get("grant_types_supported"),
                "pkce": m.get("code_challenge_methods_supported"),
                "id_token_algs": m.get("id_token_signing_alg_values_supported")}
    if s.get("kind") == "requests":
        return {"authorize_requests": len(s.get("authorize", [])), "token_requests": len(s.get("token", []))}
    return {"client_id": s.get("client_id"), "redirect_uris": s.get("redirect_uris"),
            "grant_types": s.get("grant_types"), "response_types": s.get("response_types"),
            "scopes": s.get("scopes"), "auth_method": s.get("token_endpoint_auth_method"),
            "has_secret": s.get("has_secret"), "pkce_required": s.get("pkce_required"),
            "access_ttl": s.get("access_ttl"), "refresh_ttl": s.get("refresh_ttl"),
            "refresh_rotation": s.get("refresh_rotation"), "notes": s.get("notes")}

def filter_findings(rep: Dict[str, Any], min_sev: str) -> List[Dict[str, Any]]:
    return [x for x in rep["findings"] if sev_at_least(x["severity"], min_sev)]
