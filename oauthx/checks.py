"""Audit engine: URI/secret helpers, per-client checks, provider and request rules."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any, Dict, List, Optional

from .config import CONFIG
from .parsing import as_list, human_secs
from .rules import finding


_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"}

def is_prod(c: Dict[str, Any]) -> bool:
    env = (c.get("environment") or CONFIG.get("environment") or "production").lower()
    return env.startswith("prod")

def _split_uri(u: str) -> Optional[urllib.parse.SplitResult]:
    try:
        return urllib.parse.urlsplit(u.strip())
    except ValueError:
        return None

def uri_host(u: str) -> str:
    sp = _split_uri(u)
    if not sp:
        return ""
    try:
        return (sp.hostname or "").lower()
    except ValueError:
        return ""

def is_loopback(u: str) -> bool:
    h = uri_host(u)
    return h in _LOOPBACK_HOSTS or h.startswith("127.") or h.endswith(".localhost")

def has_wildcard(u: str) -> bool:
    if "*" in u:
        return True
    if re.search(r"\{[^}]*\}|\(\.\*\)|\[\^", u):
        return True
    sp = _split_uri(u)
    if sp and sp.scheme in ("http", "https") and not sp.netloc:
        return True
    return u.strip() in ("+", "/", "")

PRIVILEGED_SCOPE_RE = re.compile(
    r"(?i)^(\*|admin|root|superuser|all|full[_-]?access|.*[:._/-]admin|admin[:._/-].*|"
    r"manage[_-]?.*|.*\.all|.*:\*|write:.*all.*|directory\.readwrite\.all|"
    r"https://www\.googleapis\.com/auth/(cloud-platform|admin\..*|drive)$|"
    r"user_impersonation|mail\.readwrite|sudo|god|owner)$")

def privileged_scopes(scopes: List[str]) -> List[str]:
    return [s for s in scopes if PRIVILEGED_SCOPE_RE.match(s)]

_WEAK_SECRETS = {"secret", "changeme", "change-me", "password", "client_secret", "test", "1234",
                 "123456", "12345678", "admin", "default", "mysecret", "supersecret", "qwerty",
                 "xxx", "todo", "your-client-secret", "<secret>", "your_client_secret"}

def secret_is_weak(s: Optional[str]) -> Optional[str]:
    if not s:
        return None
    v = str(s).strip()
    if v.startswith(("${", "$", "%(", "{{", "<env>", "<call>", "os.environ", "env(")) or v == "**********":
        return None
    if v.lower() in _WEAK_SECRETS or re.fullmatch(r"(?i)(test|dev|demo|example|sample)[-_]?\w{0,8}", v):
        return "placeholder/dictionary value"
    if len(v) < 16:
        return "only " + str(len(v)) + " characters"
    if len(set(v)) <= 4:
        return "low character diversity"
    return None

def secret_is_literal(s: Optional[str]) -> bool:
    if not s:
        return False
    v = str(s).strip()
    return not (v.startswith(("${", "$", "%(", "{{", "<", "os.environ", "env(")) or v == "**********")

def mask(s: Optional[str]) -> str:
    if not s:
        return ""
    v = str(s)
    if len(v) <= 6:
        return "*" * len(v)
    return v[:3] + "…" + "*" * 4 + v[-2:]

# ═══════════════════════════════════════════════════════════════
# AUDIT ENGINE — CLIENT RULES
# ═══════════════════════════════════════════════════════════════

def check_redirects(c: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    n = c["name"]
    uris = c["redirect_uris"]
    uses_front = any(g in c["grant_types"] for g in ("authorization_code", "implicit")) or \
        bool(c["response_types"])
    if not uris and uses_front and c["app_type"] != "service" and \
            c["source"] not in ("authlib", "django"):
        f.append(finding("OAX-R07", n, "redirect_uris: []"))
    native = c["app_type"] == "native"
    for u in uris:
        sp = _split_uri(u)
        low = u.lower()
        if has_wildcard(u):
            f.append(finding("OAX-R02", n, u))
            continue
        if sp is None:
            f.append(finding("OAX-R04", n, u, "redirect_uri could not be parsed as a URI."))
            continue
        scheme = (sp.scheme or "").lower()
        if scheme == "http":
            if is_loopback(u):
                if native or not is_prod(c):
                    pass  # RFC 8252 loopback for native apps is allowed
                else:
                    f.append(finding("OAX-R03", n, u))
            else:
                f.append(finding("OAX-R01", n, u))
        elif scheme == "https":
            if is_loopback(u) and is_prod(c) and not native:
                f.append(finding("OAX-R03", n, u))
        elif scheme and scheme not in ("http", "https"):
            if not native and c["app_type"] == "unknown":
                c["app_type"] = "native"
            if "." not in scheme and scheme not in ("urn",):
                f.append(finding("OAX-R05", n, u))
        if sp.fragment or "#" in u:
            f.append(finding("OAX-R04", n, u, "Fragment component in redirect_uri."))
        if "@" in (sp.netloc or ""):
            f.append(finding("OAX-R04", n, u, "Userinfo component in redirect_uri.",
                             severity="high"))
        q = dict(urllib.parse.parse_qsl(sp.query, keep_blank_values=True))
        for k in q:
            if k.lower() in ("next", "url", "return", "returnto", "return_to", "redirect", "redirect_url",
                             "goto", "continue", "dest", "destination", "target", "r", "u"):
                f.append(finding("OAX-R06", n, u, "Query parameter '" + k + "' looks like a forwarder."))
                break
        h = uri_host(u)
        if scheme in ("http", "https") and h and not is_loopback(u):
            if re.fullmatch(r"[\d.]+", h) or ":" in h:
                f.append(finding("OAX-R08", n, u))
            elif sp.port and sp.port not in (443, 80) and is_prod(c):
                f.append(finding("OAX-R08", n, u, "Non-standard port " + str(sp.port) + "."))
            if re.search(r"(^|\.)(ngrok\.io|ngrok-free\.app|trycloudflare\.com|localtunnel\.me|"
                         r"herokuapp\.com|vercel\.app|netlify\.app|requestbin|webhook\.site)$", h):
                f.append(finding("OAX-R06", n, u, "Redirect to shared / tunnel hosting domain (" + h + ")."
                                 , severity="medium"))
        if low.startswith("javascript:") or low.startswith("data:"):
            f.append(finding("OAX-R02", n, u, "Dangerous pseudo-scheme redirect."))
    return f

def check_pkce(c: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    n = c["name"]
    if "authorization_code" not in c["grant_types"] and "code" not in " ".join(c["response_types"]):
        return f
    meth = str(c.get("pkce_method") or "").lower()
    if meth == "plain":
        f.append(finding("OAX-P02", n, "code_challenge_method=plain"))
    if c["pkce_required"] is False or (c["pkce_required"] is None and
                                       c["client_type"] in ("public", "unknown") and
                                       c["source"] not in ("google",)):
        sev = "high" if c["client_type"] == "public" or c["app_type"] in ("spa", "native") else "medium"
        ev = "pkce_required=" + str(c["pkce_required"]) + " client_type=" + c["client_type"]
        f.append(finding("OAX-P01", n, ev, severity=sev))
    elif c["pkce_required"] is None and c["client_type"] == "confidential":
        f.append(finding("OAX-P01", n, "PKCE enforcement not configured (confidential client)",
                         severity="low"))
    return f

def check_grants(c: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    n = c["name"]
    g = [x.lower() for x in c["grant_types"]]
    rts = [x.lower().strip() for x in c["response_types"]]
    token_rt = [r for r in rts if "token" in r.split() and r.split() != ["id_token"]]
    if "implicit" in g or any(r.split() == ["token"] for r in rts) or \
            any(set(r.split()) == {"id_token", "token"} for r in rts):
        f.append(finding("OAX-G01", n, "grant_types=" + ",".join(g) + " response_types=" + ",".join(rts)))
    hybrid = [r for r in rts if "code" in r.split() and len(r.split()) > 1]
    if hybrid or "id_token" in rts:
        f.append(finding("OAX-G02", n, ",".join(hybrid or ["id_token"])))
    if "password" in g:
        f.append(finding("OAX-G03", n, "grant_types includes password"))
    if "client_credentials" in g and c["client_type"] == "public":
        f.append(finding("OAX-G04", n, "public client with client_credentials"))
    if any("device_code" in x for x in g):
        sev = "medium" if c["client_type"] == "public" and c["app_type"] in ("web", "spa") else "low"
        f.append(finding("OAX-G05", n, "device_code grant", severity=sev))
    if any(("token-exchange" in x or "jwt-bearer" in x or "saml2-bearer" in x) for x in g):
        f.append(finding("OAX-G06", n, ",".join(x for x in g if "urn:" in x)))
    _ = token_rt
    return f

def check_secrets(c: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    n = c["name"]
    public_like = c["client_type"] == "public" or c["app_type"] in ("spa", "native")
    if c["has_secret"] and public_like:
        sev = "critical"
        det = ""
        if c["source"] == "google" and c["app_type"] == "native":
            sev = "medium"
            det = "Google 'installed' secret is not confidential; never rely on it for client authentication."
        f.append(finding("OAX-S01", n, "client_secret=" + mask(c["secret_value"]) +
                         " type=" + c["client_type"] + "/" + c["app_type"], det, severity=sev))
    weak = secret_is_weak(c.get("secret_value"))
    if weak:
        f.append(finding("OAX-S02", n, mask(c["secret_value"]) + " (" + weak + ")"))
    if c.get("secret_value") and secret_is_literal(c["secret_value"]) and \
            c["source"] in ("spring", "django", "authlib", "google", "spring-authorization-server"):
        f.append(finding("OAX-S03", n, "literal secret " + mask(c["secret_value"]) + " in " + c["source"] + " config"))
    if c["has_secret"] and c.get("secret_expires") == 0:
        f.append(finding("OAX-S04", n, "client_secret_expires_at=0 / end date far future"))
    return f

def check_auth_method(c: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    n = c["name"]
    m = str(c.get("token_endpoint_auth_method") or "").lower()
    conf = c["client_type"] == "confidential" or (c["has_secret"] and c["app_type"] in ("web", "service"))
    if m == "none" and (conf or "client_credentials" in c["grant_types"]):
        f.append(finding("OAX-A01", n, "token_endpoint_auth_method=none"))
    elif m in ("client_secret_basic", "client_secret_post") and conf:
        f.append(finding("OAX-A02", n, "token_endpoint_auth_method=" + m))
    elif m == "client_secret_jwt":
        f.append(finding("OAX-A03", n, "token_endpoint_auth_method=client_secret_jwt"))
    return f

def check_scopes(c: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    n = c["name"]
    priv = privileged_scopes(c["scopes"])
    if priv:
        f.append(finding("OAX-C01", n, "scopes: " + " ".join(priv[:8])))
    if len(c["scopes"]) > 25:
        f.append(finding("OAX-C01", n, str(len(c["scopes"])) + " scopes assigned",
                         "Very large scope set assigned to a single client.", severity="low"))
    if "offline_access" in c["scopes"] and (c["client_type"] == "public" or c["app_type"] == "spa"):
        f.append(finding("OAX-C02", n, "offline_access on " + c["client_type"] + "/" + c["app_type"]))
    if c.get("full_scope") is True:
        f.append(finding("OAX-C03", n, "fullScopeAllowed=true"))
    return f

def check_tokens(c: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    n = c["name"]
    max_at = int(CONFIG.get("max_access_ttl", 3600))
    max_rt = int(CONFIG.get("max_refresh_ttl", 2592000))
    at = c.get("access_ttl")
    if at is not None and at > max_at:
        sev = "high" if at >= 86400 else "medium"
        f.append(finding("OAX-T02", n, "access token lifetime " + human_secs(at) +
                         " (limit " + human_secs(max_at) + ")", severity=sev))
    elif at is not None and at <= 0:
        f.append(finding("OAX-T02", n, "access token never expires", severity="high"))
    rt = c.get("refresh_ttl")
    issues_refresh = "refresh_token" in c["grant_types"] or "offline_access" in c["scopes"] or \
        c["source"] in ("keycloak", "django", "spring-authorization-server") or \
        c.get("refresh_rotation") is not None
    if issues_refresh:
        if rt is not None and (rt <= 0 or rt > max_rt):
            f.append(finding("OAX-T03", n, "refresh token lifetime " +
                             ("unbounded" if rt <= 0 else human_secs(rt))))
        if c.get("refresh_rotation") is False:
            sev = "medium" if c["client_type"] != "confidential" else "low"
            f.append(finding("OAX-T01", n, "refresh token rotation disabled", severity=sev))
    if c.get("sender_constrained") is None and c["client_type"] == "public" and issues_refresh \
            and c.get("refresh_rotation") is not True:
        f.append(finding("OAX-T04", n, "no DPoP / mTLS binding configured"))
    return f

def check_id_token(c: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    n = c["name"]
    alg = str(c.get("id_token_alg") or "")
    if alg.lower() == "none":
        f.append(finding("OAX-I01", n, "id_token_signed_response_alg=none"))
    elif alg.upper().startswith("HS"):
        pub = c["client_type"] == "public" or c["app_type"] in ("spa", "native")
        if pub:
            f.append(finding("OAX-I02", n, "id_token alg " + alg + " on public client"))
        else:
            f.append(finding("OAX-I02", n, "id_token alg " + alg, "Symmetric ID token signing; "
                             "prefer asymmetric algorithms.", severity="low"))
    return f

def check_cors(c: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    n = c["name"]
    for o in c["web_origins"]:
        if o.strip() in ("*", "+*") or "*" in o:
            f.append(finding("OAX-X01", n, "web origin " + o))
        elif o.strip() == "+" and any(has_wildcard(u) for u in c["redirect_uris"]):
            f.append(finding("OAX-X01", n, "'+' origins derived from wildcard redirect URIs"))
        elif o.lower().startswith("http://") and not is_loopback(o) and is_prod(c):
            f.append(finding("OAX-X02", n, o))
    return f

def check_logout(c: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    n = c["name"]
    for u in c["post_logout_redirect_uris"]:
        if u.strip() == "+":
            if any(has_wildcard(r) for r in c["redirect_uris"]):
                f.append(finding("OAX-L01", n, "'+' inherits wildcard redirect URIs"))
            continue
        if has_wildcard(u):
            f.append(finding("OAX-L01", n, u, "Wildcard post-logout redirect.", severity="high"))
        elif u.lower().startswith("http://") and not (is_loopback(u) and not is_prod(c)):
            f.append(finding("OAX-L01", n, u, "Plain-http post-logout redirect."))
    return f

CLIENT_CHECKS = [check_redirects, check_pkce, check_grants, check_secrets, check_auth_method,
                 check_scopes, check_tokens, check_id_token, check_cors, check_logout]

def audit_client(c: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for chk in CLIENT_CHECKS:
        try:
            out += chk(c)
        except Exception as e:
            out.append(finding("OAX-Z01", c.get("name", "client"), chk.__name__ + ": " + str(e)[:100],
                               "Internal check error recovered."))
    return out

# ═══════════════════════════════════════════════════════════════
# AUDIT ENGINE — PROVIDER RULES
# ═══════════════════════════════════════════════════════════════

_ENDPOINT_KEYS = ["issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint",
                  "jwks_uri", "registration_endpoint", "end_session_endpoint", "revocation_endpoint",
                  "introspection_endpoint", "pushed_authorization_request_endpoint",
                  "device_authorization_endpoint"]

def audit_provider(p: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    m = p.get("meta") or {}
    n = p["name"]
    missing = [k for k in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri",
                           "response_types_supported") if not m.get(k)]
    if missing:
        f.append(finding("OAX-M09", n, "missing: " + ", ".join(missing)))
    for k in _ENDPOINT_KEYS:
        v = m.get(k)
        if isinstance(v, str) and v.lower().startswith("http://") and not is_loopback(v):
            f.append(finding("OAX-M01", n, k + "=" + v))
    algs = [str(a) for a in as_list(m.get("id_token_signing_alg_values_supported"))]
    for key in ("id_token_signing_alg_values_supported", "request_object_signing_alg_values_supported",
                "userinfo_signing_alg_values_supported", "token_endpoint_auth_signing_alg_values_supported"):
        if any(str(a).lower() == "none" for a in as_list(m.get(key))):
            sev = "critical" if key.startswith("id_token") else "high"
            f.append(finding("OAX-M02", n, key + " contains none", severity=sev))
    if algs and all(a.upper().startswith("HS") or a.lower() == "none" for a in algs):
        f.append(finding("OAX-M10", n, "id_token algs: " + ",".join(algs)))
    ccm = [str(x) for x in as_list(m.get("code_challenge_methods_supported"))]
    if "S256" not in ccm:
        f.append(finding("OAX-M03", n, "code_challenge_methods_supported=" + (",".join(ccm) or "absent")))
    if "plain" in ccm:
        f.append(finding("OAX-P02", n, "provider advertises plain PKCE", severity="low"))
    rts = [str(x) for x in (m.get("response_types_supported") or []) if isinstance(x, str)]
    front = [r for r in rts if "token" in r.split()]
    if front:
        f.append(finding("OAX-M04", n, "response_types_supported: " + ", ".join(front)))
    gts = [str(x) for x in as_list(m.get("grant_types_supported"))]
    if "password" in gts:
        f.append(finding("OAX-M05", n, "grant_types_supported includes password"))
    if "implicit" in gts and not front:
        f.append(finding("OAX-M04", n, "grant_types_supported includes implicit"))
    tam = [str(x) for x in as_list(m.get("token_endpoint_auth_methods_supported"))]
    if "none" in tam:
        f.append(finding("OAX-M08", n, "token_endpoint_auth_methods_supported includes none"))
    if tam and not any(x in tam for x in ("private_key_jwt", "tls_client_auth",
                                           "self_signed_tls_client_auth")):
        f.append(finding("OAX-A02", n, "no asymmetric client auth: " + ",".join(tam), severity="info"))
    iss = str(m.get("issuer") or "")
    src = p.get("fetched_from") or ""
    if iss and src:
        if uri_host(iss) and uri_host(src) and uri_host(iss) != uri_host(src):
            f.append(finding("OAX-M06", n, "issuer " + iss + " ≠ fetched from " + src, severity="high"))
    ae = str(m.get("authorization_endpoint") or "")
    te = str(m.get("token_endpoint") or "")
    if iss and ae and uri_host(ae) and uri_host(iss) and \
            not uri_host(ae).endswith(uri_host(iss).split(".", 1)[-1]):
        f.append(finding("OAX-M06", n, "authorization_endpoint host " + uri_host(ae) +
                         " differs from issuer host " + uri_host(iss), severity="low"))
    if m and m.get("authorization_response_iss_parameter_supported") is not True:
        f.append(finding("OAX-M06", n, "authorization_response_iss_parameter_supported not true",
                         "RFC 9207 'iss' response parameter not advertised (mix-up defence).",
                         severity="info"))
    if m and not m.get("pushed_authorization_request_endpoint"):
        f.append(finding("OAX-M07", n, "no pushed_authorization_request_endpoint"))
    if m and not (m.get("dpop_signing_alg_values_supported") or
                  m.get("tls_client_certificate_bound_access_tokens")):
        f.append(finding("OAX-T04", n, "no DPoP / mTLS bound tokens advertised"))
    modes = [str(x) for x in as_list(m.get("response_modes_supported"))]
    if front and "query" in modes and "form_post" not in modes:
        f.append(finding("OAX-Q05", n, "response_modes_supported: " + ",".join(modes)))
    cors = m.get("x_cors_allowed_origins") or m.get("cors_allowed_origins") or \
        m.get("allowed_cors_origins")
    if cors and any("*" in str(o) for o in as_list(cors)):
        f.append(finding("OAX-X01", n, "token endpoint CORS: " + str(cors)[:80]))
    es = str(m.get("end_session_endpoint") or "")
    if es.lower().startswith("http://"):
        f.append(finding("OAX-L01", n, "end_session_endpoint over http: " + es))
    _ = te
    return f

# ═══════════════════════════════════════════════════════════════
# AUDIT ENGINE — REQUEST SAMPLE RULES
# ═══════════════════════════════════════════════════════════════

def audit_requests(rq: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    for a in rq["authorize"]:
        q = a["params"]
        subj = rq["name"] + ":L" + str(a["line"])
        url_short = a["url"][:120]
        for k in ("client_secret", "access_token", "password", "refresh_token", "id_token_hint"):
            if k in q and k != "id_token_hint":
                f.append(finding("OAX-Q03", subj, k + "=" + mask(q[k]) + " in " + url_short))
        if a.get("leaky"):
            continue
        rt = str(q.get("response_type", "")).split()
        scopes = str(q.get("scope", "")).split()
        has_pkce = bool(q.get("code_challenge"))
        if "code" in rt and not has_pkce:
            f.append(finding("OAX-P01", subj, "authorize request without code_challenge"))
        if str(q.get("code_challenge_method", "")).lower() == "plain":
            f.append(finding("OAX-P02", subj, "code_challenge_method=plain"))
        elif has_pkce and not q.get("code_challenge_method"):
            f.append(finding("OAX-P02", subj, "code_challenge_method omitted (defaults to plain)",
                             severity="low"))
        if not q.get("state"):
            sev = "high" if not has_pkce else "low"
            f.append(finding("OAX-Q01", subj, "no state parameter", severity=sev,
                             detail="" if not has_pkce else
                             "PKCE present; state still recommended for CSRF-safe error handling."))
        elif len(q.get("state", "")) < 8:
            f.append(finding("OAX-Q01", subj, "state='" + q["state"] + "' (too short / guessable)",
                             severity="medium"))
        if "openid" in scopes and not q.get("nonce"):
            sev = "medium" if ("id_token" in rt or "token" in rt) else "low"
            f.append(finding("OAX-Q02", subj, "openid scope without nonce", severity=sev))
        if "token" in rt or rt == ["id_token"]:
            f.append(finding("OAX-G01" if "token" in rt else "OAX-G02", subj,
                             "response_type=" + " ".join(rt)))
        elif "code" in rt and len(rt) > 1:
            f.append(finding("OAX-G02", subj, "response_type=" + " ".join(rt)))
        if str(q.get("response_mode", "")).lower() == "query" and ("token" in rt or "id_token" in rt):
            f.append(finding("OAX-Q05", subj, "response_mode=query with " + " ".join(rt)))
        ru = q.get("redirect_uri", "")
        if ru:
            if ru.lower().startswith("http://") and not is_loopback(ru):
                f.append(finding("OAX-Q04", subj, "redirect_uri=" + ru))
            if has_wildcard(ru):
                f.append(finding("OAX-R02", subj, "redirect_uri=" + ru))
        priv = privileged_scopes(scopes)
        if priv:
            f.append(finding("OAX-C01", subj, "scope=" + " ".join(priv)))
        if a["url"].lower().startswith("http://") and not is_loopback(a["url"]):
            f.append(finding("OAX-M01", subj, "authorization endpoint over http: " + url_short))
    for t in rq["token"]:
        q = t["params"]
        subj = rq["name"] + ":L" + str(t["line"])
        gt = q.get("grant_type", "")
        if gt == "password":
            f.append(finding("OAX-G03", subj, "grant_type=password in token request"))
        if gt == "authorization_code" and not q.get("code_verifier"):
            f.append(finding("OAX-Q07", subj, "authorization_code without code_verifier"))
        if q.get("client_secret") and t.get("basic_auth") is False:
            f.append(finding("OAX-A02", subj, "client_secret sent in POST body (client_secret_post)",
                             severity="info"))
        weak = secret_is_weak(q.get("client_secret"))
        if weak:
            f.append(finding("OAX-S02", subj, mask(q.get("client_secret")) + " (" + weak + ")"))
        if "offline_access" in str(q.get("scope", "")).split() and not q.get("client_secret") \
                and not q.get("client_assertion"):
            f.append(finding("OAX-C02", subj, "public client requests offline_access"))
    return f
