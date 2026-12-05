"""Framework adapters: turn vendor configs into the canonical client model.

Covers RFC 7591 / OIDC dynamic registration, Keycloak (client & realm export),
Azure AD / Entra manifests, Google client_secrets.json, Spring Security OAuth2,
Django OAuth Toolkit and Authlib register() calls, plus redirect-URI lists and
authorize/token request samples.
"""

from __future__ import annotations

import ast
import re
import urllib.parse
from typing import Any, Dict, List, Optional

from .model import (new_client, new_requests, _add_grants, _add_uris,
                    _infer_client_type)
from .parsing import (as_list, dget, dpath, parse_duration, parse_properties,
                      truthy, _extract_json_block)


def adapt_registration(d: Dict[str, Any], name: str = "") -> Dict[str, Any]:
    c = new_client(name or str(dget(d, "client_name", "client_id", default="client")), "rfc7591")
    c["client_id"] = str(dget(d, "client_id", default="") or "")
    _add_uris(c["redirect_uris"], dget(d, "redirect_uris", "redirect_uri", "redirectUris"))
    _add_uris(c["post_logout_redirect_uris"], dget(d, "post_logout_redirect_uris",
                                                   "post_logout_redirect_uri"))
    _add_uris(c["web_origins"], dget(d, "allowed_cors_origins", "allowed_origins", "web_origins",
                                     "cors_origins", "javascript_origins"))
    for g in as_list(dget(d, "grant_types", "grant_type", "authorized_grant_types")):
        _add_grants(c, g)
    c["response_types"] = as_list(dget(d, "response_types", "response_type"))
    if c["response_types"] and all(" " in r for r in dget(d, "response_types", default=[]) or []):
        c["response_types"] = [str(r) for r in dget(d, "response_types")]
    c["scopes"] = as_list(dget(d, "scope", "scopes", "default_scopes", "allowed_scopes"))
    c["token_endpoint_auth_method"] = dget(d, "token_endpoint_auth_method", "client_authentication_method")
    sec = dget(d, "client_secret", "secret")
    if sec:
        c["has_secret"] = True; c["secret_value"] = str(sec)
    exp = dget(d, "client_secret_expires_at")
    if exp is not None:
        try:
            c["secret_expires"] = int(exp)
        except (TypeError, ValueError):
            pass
    at = str(dget(d, "application_type", "app_type", "client_type", default="") or "").lower()
    if at in ("native", "mobile", "desktop"):
        c["app_type"] = "native"
    elif at in ("spa", "browser", "user-agent-based", "javascript", "single_page"):
        c["app_type"] = "spa"
    elif at in ("public",):
        c["client_type"] = "public"
    elif at in ("confidential",):
        c["client_type"] = "confidential"
    elif at == "web":
        c["app_type"] = "web"
    pk = dget(d, "require_pkce", "pkce_required", "requirePkce", "code_challenge_required")
    c["pkce_required"] = truthy(pk)
    c["pkce_method"] = dget(d, "code_challenge_method", "pkce_method")
    c["id_token_alg"] = dget(d, "id_token_signed_response_alg")
    c["access_ttl"] = parse_duration(dget(d, "access_token_lifetime", "access_token_ttl",
                                          "access_token_validity", "accessTokenLifespan"))
    c["refresh_ttl"] = parse_duration(dget(d, "refresh_token_lifetime", "refresh_token_ttl",
                                           "refresh_token_validity"))
    rot = dget(d, "refresh_token_rotation", "rotate_refresh_token", "reuse_refresh_tokens")
    if rot is not None:
        t = truthy(rot)
        if "reuse_refresh_tokens" in d and t is not None:
            t = not t
        c["refresh_rotation"] = t
    if truthy(dget(d, "dpop_bound_access_tokens", "tls_client_certificate_bound_access_tokens")):
        c["sender_constrained"] = True
    if dget(d, "post_logout_redirect_uris") is None and dget(d, "logout_uri"):
        _add_uris(c["post_logout_redirect_uris"], dget(d, "logout_uri"))
    _infer_client_type(c)
    return c

# ── Keycloak ──

def _kc_attr(attrs: Dict[str, Any], key: str) -> Any:
    return attrs.get(key) if isinstance(attrs, dict) else None

def adapt_keycloak_client(d: Dict[str, Any], realm: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    c = new_client(str(d.get("clientId") or d.get("name") or "keycloak-client"), "keycloak")
    c["client_id"] = str(d.get("clientId") or "")
    attrs = d.get("attributes") if isinstance(d.get("attributes"), dict) else {}
    _add_uris(c["redirect_uris"], d.get("redirectUris"))
    _add_uris(c["web_origins"], d.get("webOrigins"))
    _add_uris(c["post_logout_redirect_uris"], _kc_attr(attrs, "post.logout.redirect.uris"))
    public = truthy(d.get("publicClient"))
    bearer = truthy(d.get("bearerOnly"))
    if public:
        c["client_type"] = "public"
    elif public is False:
        c["client_type"] = "confidential"
    if bearer:
        c["app_type"] = "service"
    if truthy(d.get("standardFlowEnabled", True)):
        _add_grants(c, "authorization_code")
        c["response_types"].append("code")
    if truthy(d.get("implicitFlowEnabled")):
        _add_grants(c, "implicit")
        c["response_types"] += ["token", "id_token token"]
    if truthy(d.get("directAccessGrantsEnabled")):
        _add_grants(c, "password")
    if truthy(d.get("serviceAccountsEnabled")):
        _add_grants(c, "client_credentials"); c["service_account"] = True
    if truthy(_kc_attr(attrs, "oauth2.device.authorization.grant.enabled")):
        _add_grants(c, "urn:ietf:params:oauth:grant-type:device_code"); c["device_grant"] = True
    if truthy(_kc_attr(attrs, "oidc.ciba.grant.enabled")):
        _add_grants(c, "urn:openid:params:grant-type:ciba")
    if truthy(_kc_attr(attrs, "standard.token.exchange.enabled")):
        _add_grants(c, "urn:ietf:params:oauth:grant-type:token-exchange")
    sec = d.get("secret")
    if sec and str(sec) not in ("**********",):
        c["has_secret"] = True; c["secret_value"] = str(sec)
    elif sec:
        c["has_secret"] = True
    auth = str(d.get("clientAuthenticatorType") or "")
    if public:
        c["token_endpoint_auth_method"] = "none"
    elif auth:
        c["token_endpoint_auth_method"] = {
            "client-secret": "client_secret_basic", "client-jwt": "private_key_jwt",
            "client-secret-jwt": "client_secret_jwt", "client-x509": "tls_client_auth",
        }.get(auth, auth)
    pk = _kc_attr(attrs, "pkce.code.challenge.method")
    if pk:
        c["pkce_required"] = True; c["pkce_method"] = str(pk)
    elif "pkce.code.challenge.method" in attrs or attrs:
        c["pkce_required"] = False
    c["id_token_alg"] = _kc_attr(attrs, "id.token.signed.response.alg") or None
    c["access_ttl"] = parse_duration(_kc_attr(attrs, "access.token.lifespan"))
    if c["access_ttl"] is None and realm:
        c["access_ttl"] = parse_duration(realm.get("accessTokenLifespan"))
    sess = parse_duration(_kc_attr(attrs, "client.session.max.lifespan"))
    if sess is None and realm:
        sess = parse_duration(realm.get("ssoSessionMaxLifespan"))
    c["refresh_ttl"] = sess
    if realm is not None and "revokeRefreshToken" in realm:
        c["refresh_rotation"] = truthy(realm.get("revokeRefreshToken"))
    if truthy(_kc_attr(attrs, "use.refresh.tokens")) is False:
        c["refresh_rotation"] = True  # no refresh tokens at all → nothing to rotate
        c["notes"].append("refresh tokens disabled for client")
    if truthy(_kc_attr(attrs, "tls.client.certificate.bound.access.tokens")) or \
            truthy(_kc_attr(attrs, "dpop.bound.access.tokens")):
        c["sender_constrained"] = True
    c["full_scope"] = truthy(d.get("fullScopeAllowed"))
    c["scopes"] = as_list(d.get("defaultClientScopes")) + as_list(d.get("optionalClientScopes"))
    if not c["has_secret"] and c["client_type"] == "unknown":
        c["client_type"] = "public" if public is None else c["client_type"]
    _infer_client_type(c)
    return c

def adapt_keycloak_realm(d: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    builtin = {"account", "account-console", "admin-cli", "broker", "realm-management",
               "security-admin-console"}
    for cl in d.get("clients") or []:
        if not isinstance(cl, dict):
            continue
        if str(cl.get("clientId")) in builtin:
            continue
        c = adapt_keycloak_client(cl, d)
        c["name"] = str(d.get("realm", "realm")) + "/" + c["name"]
        out.append(c)
    return out

# ── Azure AD / Entra ID application manifest ──

def adapt_azure_manifest(d: Dict[str, Any]) -> Dict[str, Any]:
    c = new_client(str(d.get("displayName") or d.get("name") or d.get("appId") or "azure-app"), "azure")
    c["client_id"] = str(d.get("appId") or "")
    for item in d.get("replyUrlsWithType") or []:
        if isinstance(item, dict) and item.get("url"):
            _add_uris(c["redirect_uris"], [item["url"]])
            t = str(item.get("type") or "").lower()
            if t == "spa":
                c["app_type"] = "spa"
            elif t == "installedclient" and c["app_type"] == "unknown":
                c["app_type"] = "native"
    _add_uris(c["redirect_uris"], d.get("replyUrls"))
    web = d.get("web") if isinstance(d.get("web"), dict) else {}
    spa = d.get("spa") if isinstance(d.get("spa"), dict) else {}
    pub = d.get("publicClient") if isinstance(d.get("publicClient"), dict) else {}
    _add_uris(c["redirect_uris"], web.get("redirectUris"))
    if spa.get("redirectUris"):
        _add_uris(c["redirect_uris"], spa.get("redirectUris")); c["app_type"] = "spa"
    if pub.get("redirectUris"):
        _add_uris(c["redirect_uris"], pub.get("redirectUris"))
        if c["app_type"] == "unknown":
            c["app_type"] = "native"
    imp = web.get("implicitGrantSettings") if isinstance(web.get("implicitGrantSettings"), dict) else {}
    at_imp = truthy(d.get("oauth2AllowImplicitFlow")) or truthy(imp.get("enableAccessTokenIssuance"))
    id_imp = truthy(d.get("oauth2AllowIdTokenImplicitFlow")) or truthy(imp.get("enableIdTokenIssuance"))
    _add_grants(c, "authorization_code"); c["response_types"].append("code")
    if at_imp:
        _add_grants(c, "implicit"); c["response_types"].append("token")
    if id_imp:
        c["response_types"].append("id_token")
    allow_pub = truthy(d.get("allowPublicClient")) or truthy(d.get("isFallbackPublicClient"))
    if allow_pub:
        c["client_type"] = "public"
        _add_grants(c, "password", "urn:ietf:params:oauth:grant-type:device_code")
        c["device_grant"] = True
        c["notes"].append("allowPublicClient enables ROPC & device code flows")
    creds = (d.get("passwordCredentials") or []) + (d.get("keyCredentials") or [])
    pw = d.get("passwordCredentials") or []
    if pw:
        c["has_secret"] = True
        for p in pw:
            if isinstance(p, dict):
                if p.get("value") or p.get("secretText"):
                    c["secret_value"] = str(p.get("value") or p.get("secretText"))
                end = str(p.get("endDateTime") or p.get("endDate") or "")
                if end.startswith(("2299", "9999")):
                    c["secret_expires"] = 0
                elif end:
                    c["secret_expires"] = 1
    if creds and c["client_type"] == "unknown":
        c["client_type"] = "confidential"
    if d.get("keyCredentials"):
        c["token_endpoint_auth_method"] = "private_key_jwt"
    elif pw:
        c["token_endpoint_auth_method"] = "client_secret_post"
    if c["app_type"] == "spa" and c["client_type"] == "unknown":
        c["client_type"] = "public"
    c["pkce_required"] = True if c["app_type"] == "spa" else None
    if c["app_type"] == "spa":
        c["notes"].append("Entra ID enforces PKCE for SPA redirect platform")
    for r in d.get("requiredResourceAccess") or []:
        for ra in (r.get("resourceAccess") or []) if isinstance(r, dict) else []:
            if isinstance(ra, dict) and ra.get("type") == "Role":
                c["scopes"].append("app-role:" + str(ra.get("id", ""))[:8])
    for api_scope in dpath(d, "api.oauth2PermissionScopes", []) or d.get("oauth2Permissions") or []:
        if isinstance(api_scope, dict) and api_scope.get("value"):
            c["scopes"].append(str(api_scope["value"]))
    _add_uris(c["post_logout_redirect_uris"], d.get("logoutUrl") or web.get("logoutUrl"))
    aud = str(d.get("signInAudience") or "")
    if aud:
        c["notes"].append("signInAudience=" + aud)
    if c["has_secret"] and c["client_type"] == "unknown":
        c["client_type"] = "confidential"
    _infer_client_type(c)
    return c

# ── Google client_secrets.json ──

def adapt_google(d: Dict[str, Any]) -> Dict[str, Any]:
    kind = "web" if "web" in d else "installed"
    body = d.get(kind) if isinstance(d.get(kind), dict) else {}
    c = new_client(str(body.get("project_id") or body.get("client_id") or "google-client")[:60], "google")
    c["client_id"] = str(body.get("client_id") or "")
    _add_uris(c["redirect_uris"], body.get("redirect_uris"))
    _add_uris(c["web_origins"], body.get("javascript_origins"))
    sec = body.get("client_secret")
    if sec:
        c["has_secret"] = True; c["secret_value"] = str(sec)
    c["app_type"] = "web" if kind == "web" else "native"
    c["client_type"] = "confidential" if kind == "web" else "public"
    _add_grants(c, "authorization_code"); c["response_types"].append("code")
    c["token_endpoint_auth_method"] = "client_secret_post" if sec else "none"
    c["notes"].append("Google " + kind + " client")
    if kind == "installed" and sec:
        c["notes"].append("Google issues secrets to installed apps but treats them as non-confidential")
    _infer_client_type(c)
    return c

# ── Spring Security OAuth2 client / Authorization Server ──

def adapt_spring(flat: Dict[str, Any]) -> List[Dict[str, Any]]:
    regs: Dict[str, Dict[str, Any]] = {}
    pref = "spring.security.oauth2.client.registration."
    for k, v in flat.items():
        kk = k.replace("_", "-")
        if kk.startswith(pref):
            rest = kk[len(pref):]
            if "." in rest:
                name, prop = rest.split(".", 1)
                regs.setdefault(name, {})[prop] = v
    out: List[Dict[str, Any]] = []
    for name, p in regs.items():
        c = new_client(name, "spring")
        c["client_id"] = str(p.get("client-id") or "")
        sec = p.get("client-secret")
        if sec:
            c["has_secret"] = True; c["secret_value"] = str(sec)
        g = str(p.get("authorization-grant-type") or "authorization_code")
        _add_grants(c, g)
        if g == "authorization_code":
            c["response_types"].append("code")
        _add_uris(c["redirect_uris"], p.get("redirect-uri") or p.get("redirect-uri-template"))
        c["scopes"] = as_list(p.get("scope"))
        meth = p.get("client-authentication-method")
        if meth:
            c["token_endpoint_auth_method"] = {"basic": "client_secret_basic", "post": "client_secret_post",
                                               "none": "none"}.get(str(meth), str(meth))
        c["client_type"] = "public" if str(meth or "") == "none" else ("confidential" if sec else "unknown")
        c["app_type"] = "web"
        c["notes"].append("Spring Security OAuth2 client (PKCE automatic only for public clients)")
        c["pkce_required"] = True if c["client_type"] == "public" else None
        _infer_client_type(c)
        out.append(c)
    # Spring Authorization Server registered client settings
    asp = "spring.security.oauth2.authorizationserver.client."
    sas: Dict[str, Dict[str, Any]] = {}
    for k, v in flat.items():
        kk = k.replace("_", "-")
        if kk.startswith(asp):
            rest = kk[len(asp):]
            if "." in rest:
                name, prop = rest.split(".", 1)
                sas.setdefault(name, {})[prop] = v
    for name, p in sas.items():
        c = new_client(name, "spring-authorization-server")
        c["client_id"] = str(p.get("registration.client-id") or name)
        sec = p.get("registration.client-secret")
        if sec:
            c["has_secret"] = True; c["secret_value"] = str(sec)
        for g in as_list(p.get("registration.authorization-grant-types")):
            _add_grants(c, g)
        if "authorization_code" in c["grant_types"]:
            c["response_types"].append("code")
        _add_uris(c["redirect_uris"], p.get("registration.redirect-uris"))
        _add_uris(c["post_logout_redirect_uris"], p.get("registration.post-logout-redirect-uris"))
        c["scopes"] = as_list(p.get("registration.scopes"))
        meths = as_list(p.get("registration.client-authentication-methods"))
        if meths:
            c["token_endpoint_auth_method"] = meths[0]
        c["pkce_required"] = truthy(p.get("require-proof-key"))
        if c["pkce_required"] is None:
            c["pkce_required"] = False
        c["access_ttl"] = parse_duration(p.get("token.access-token-time-to-live"))
        c["refresh_ttl"] = parse_duration(p.get("token.refresh-token-time-to-live"))
        reuse = truthy(p.get("token.reuse-refresh-tokens"))
        c["refresh_rotation"] = None if reuse is None else not reuse
        c["id_token_alg"] = p.get("token.id-token-signature-algorithm")
        _infer_client_type(c)
        out.append(c)
    return out

# ── Django OAuth Toolkit ──

def _py_dict_literal(text: str, name: str) -> Optional[Dict[str, Any]]:
    m = re.search(r"^\s*" + re.escape(name) + r"\s*=\s*\{", text, re.M)
    if not m:
        return None
    blk = _extract_json_block(text[m.end() - 1:]) or ""
    try:
        tree = ast.parse("x = " + blk, mode="exec")
    except SyntaxError:
        return None
    node = tree.body[0].value  # type: ignore[attr-defined]
    out: Dict[str, Any] = {}
    if not isinstance(node, ast.Dict):
        return None
    for k, v in zip(node.keys, node.values):
        if not isinstance(k, ast.Constant):
            continue
        try:
            out[str(k.value)] = ast.literal_eval(v)
        except (ValueError, SyntaxError, TypeError):
            out[str(k.value)] = ast.unparse(v) if hasattr(ast, "unparse") else "<expr>"
    return out

def adapt_django(text: str) -> List[Dict[str, Any]]:
    d = _py_dict_literal(text, "OAUTH2_PROVIDER") or {}
    c = new_client("django-oauth-toolkit", "django")
    c["client_type"] = "unknown"
    pk = d.get("PKCE_REQUIRED")
    c["pkce_required"] = True if pk is None else (truthy(pk) if not isinstance(pk, str) else True)
    if pk is None:
        c["notes"].append("PKCE_REQUIRED default is True since DOT 2.0")
    c["access_ttl"] = parse_duration(d.get("ACCESS_TOKEN_EXPIRE_SECONDS", 36000))
    c["refresh_ttl"] = parse_duration(d.get("REFRESH_TOKEN_EXPIRE_SECONDS"))
    if d.get("REFRESH_TOKEN_EXPIRE_SECONDS") is None:
        c["refresh_ttl"] = 0
    rot = d.get("ROTATE_REFRESH_TOKEN")
    c["refresh_rotation"] = True if rot is None else truthy(rot)
    schemes = as_list(d.get("ALLOWED_REDIRECT_URI_SCHEMES"))
    if "http" in schemes:
        c["redirect_uris"].append("http://<any-registered-host>/")
        c["notes"].append("ALLOWED_REDIRECT_URI_SCHEMES permits http")
    c["scopes"] = list((d.get("SCOPES") or {}).keys()) if isinstance(d.get("SCOPES"), dict) else []
    alg = d.get("OIDC_RSA_PRIVATE_KEY")
    if d.get("OIDC_ENABLED") and not alg:
        c["notes"].append("OIDC enabled without RSA key → HS256 ID tokens")
        c["id_token_alg"] = "HS256"
    if re.search(r"CORS_(ORIGIN_)?ALLOW_ALL(_ORIGINS)?\s*=\s*True", text):
        c["web_origins"].append("*")
    m = re.search(r"CORS_ALLOWED_ORIGINS\s*=\s*\[([^\]]*)\]", text)
    if m:
        _add_uris(c["web_origins"], re.findall(r"['\"]([^'\"]+)['\"]", m.group(1)))
    _add_grants(c, "authorization_code")
    if not d and not c["web_origins"]:
        c["notes"].append("OAUTH2_PROVIDER dict not found; defaults assumed")
    return [c]

# ── Authlib ──

def _kwargs_of_call(src: str) -> Dict[str, Any]:
    try:
        tree = ast.parse("f(" + src + ")", mode="eval")
    except SyntaxError:
        return {}
    call = tree.body
    out: Dict[str, Any] = {}
    if not isinstance(call, ast.Call):
        return out
    for kw in call.keywords:
        if kw.arg is None:
            continue
        try:
            out[kw.arg] = ast.literal_eval(kw.value)
        except (ValueError, SyntaxError, TypeError):
            if isinstance(kw.value, ast.Call):
                out[kw.arg] = "<call>"
            elif isinstance(kw.value, ast.Subscript) or isinstance(kw.value, ast.Attribute):
                out[kw.arg] = "<env>"
            else:
                out[kw.arg] = "<expr>"
    if call.args and isinstance(call.args[0], ast.Constant):
        out.setdefault("name", call.args[0].value)
    return out

def _call_args_block(text: str, start: int) -> str:
    depth = 0
    for i in range(start, len(text)):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
    return text[start + 1:]

def adapt_authlib(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for m in re.finditer(r"\.register\s*\(", text):
        kw = _kwargs_of_call(_call_args_block(text, m.end() - 1))
        name = str(kw.get("name") or "authlib-client")
        c = new_client(name, "authlib")
        c["client_id"] = str(kw.get("client_id") or "")
        sec = kw.get("client_secret")
        if sec and sec not in ("<env>", "<call>", "<expr>"):
            c["has_secret"] = True; c["secret_value"] = str(sec)
        elif sec:
            c["has_secret"] = True
        ck = kw.get("client_kwargs") if isinstance(kw.get("client_kwargs"), dict) else {}
        c["scopes"] = as_list(ck.get("scope") or kw.get("scope"))
        meth = ck.get("code_challenge_method") or kw.get("code_challenge_method")
        c["pkce_required"] = bool(meth)
        c["pkce_method"] = meth
        c["token_endpoint_auth_method"] = ck.get("token_endpoint_auth_method") or (
            "client_secret_basic" if sec else None)
        _add_grants(c, "authorization_code"); c["response_types"].append("code")
        _add_uris(c["redirect_uris"], kw.get("redirect_uri"))
        url = str(kw.get("server_metadata_url") or kw.get("authorize_url") or "")
        if url.startswith("http://"):
            c["notes"].append("metadata/authorize URL over http: " + url)
            c["redirect_uris"].append(url) if "redirect" in url else None
        c["app_type"] = "web"
        _infer_client_type(c)
        out.append(c)
    # Flask-style config keys  e.g. GOOGLE_CLIENT_SECRET = '...'
    if not out:
        pv = parse_properties(text)
        ids = [k for k in pv if k.upper().endswith("_CLIENT_ID")]
        for k in ids:
            pre = k[: -len("_CLIENT_ID")]
            c = new_client(pre.lower() or "flask-client", "authlib")
            c["client_id"] = str(pv[k])
            s = pv.get(pre + "_CLIENT_SECRET")
            if s:
                c["has_secret"] = True; c["secret_value"] = str(s)
            ckw = str(pv.get(pre + "_CLIENT_KWARGS") or "")
            c["pkce_required"] = "code_challenge_method" in ckw
            c["scopes"] = re.findall(r"[\w:./-]+", re.search(r"scope['\"]?\s*:\s*['\"]([^'\"]*)", ckw).group(1)) \
                if re.search(r"scope['\"]?\s*:\s*['\"]([^'\"]*)", ckw) else []
            _add_grants(c, "authorization_code")
            _infer_client_type(c)
            out.append(c)
    return out

# ── authorize / token request samples & redirect-URI lists ──

_URL_RE = re.compile(r"""(?i)\b((?:https?|[a-z][a-z0-9+.\-]{1,30}):(?://)?[^\s"'<>`]+)""")

def parse_request_samples(text: str) -> Dict[str, Any]:
    """Extract authorize URLs and token requests (curl / raw HTTP / form bodies)."""
    rq = new_requests()
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        ln = line.strip()
        if not ln:
            continue
        for m in _URL_RE.finditer(ln):
            u = m.group(1).rstrip(").,;")
            try:
                pu = urllib.parse.urlsplit(u)
            except ValueError:
                continue
            q = dict(urllib.parse.parse_qsl(pu.query, keep_blank_values=True))
            if "response_type" in q or "client_id" in q and "redirect_uri" in q:
                rq["authorize"].append({"url": u, "params": q, "line": idx + 1})
            elif any(k in q for k in ("client_secret", "access_token", "password")):
                rq["authorize"].append({"url": u, "params": q, "line": idx + 1, "leaky": True})
        # raw HTTP request line
        m = re.match(r"^(GET|POST)\s+(\S+)\s+HTTP/", ln)
        if m and m.group(1) == "GET" and "?" in m.group(2):
            q = dict(urllib.parse.parse_qsl(m.group(2).split("?", 1)[1], keep_blank_values=True))
            if "response_type" in q:
                rq["authorize"].append({"url": m.group(2), "params": q, "line": idx + 1})
        # form-encoded bodies (curl -d / raw body)
        for body in re.findall(r"(?:-d|--data(?:-urlencode|-raw)?)\s+['\"]?([^'\"\s]+)", ln) or (
                [ln] if re.match(r"^[\w.%-]+=[^&\s]*(&[\w.%-]+=[^&\s]*)+$", ln) else []):
            q = dict(urllib.parse.parse_qsl(body, keep_blank_values=True))
            if "grant_type" in q:
                hdr_auth = any("authorization: basic" in x.lower() for x in lines)
                rq["token"].append({"params": q, "line": idx + 1, "basic_auth": hdr_auth})
    return rq

def parse_redirect_list(text: str) -> Dict[str, Any]:
    c = new_client("redirect-uri-list", "uri-list")
    for line in text.splitlines():
        ln = line.strip().strip(",").strip("\"'")
        if not ln or ln.startswith("#"):
            continue
        for m in _URL_RE.finditer(ln):
            _add_uris(c["redirect_uris"], [m.group(1).rstrip(",;\"'")])
        if ln.startswith("*") or (ln.startswith("/") and "*" in ln):
            _add_uris(c["redirect_uris"], [ln])
    c["notes"].append("plain URI list — client type unknown")
    _infer_client_type(c)
    return c
