"""Built-in example configurations and the --demo self-test."""

from __future__ import annotations

import json
import textwrap
from typing import Any, Dict, List, Tuple

from .audit import audit_all
from .constants import sev_at_least
from .detect import load_subjects
from .rules import RULES
from .ui import C, color, err, ok, print_header, progress_bar


DEMO_WEAK_CLIENT = {
    "client_name": "demo-weak-spa",
    "client_id": "weak-spa-001",
    "application_type": "spa",
    "client_secret": "secret",
    "token_endpoint_auth_method": "none",
    "redirect_uris": ["http://app.example.com/callback", "https://*.example.com/cb",
                      "https://app.example.com/login?next=/home"],
    "post_logout_redirect_uris": ["http://app.example.com/bye"],
    "grant_types": ["authorization_code", "implicit", "password", "refresh_token"],
    "response_types": ["code", "token", "code id_token token"],
    "scope": "openid profile offline_access admin",
    "require_pkce": False,
    "id_token_signed_response_alg": "none",
    "access_token_lifetime": 86400,
    "refresh_token_lifetime": 0,
    "refresh_token_rotation": False,
    "allowed_cors_origins": ["*"],
}

DEMO_HARDENED_CLIENT = {
    "client_name": "demo-hardened-web",
    "client_id": "hardened-web-001",
    "application_type": "web",
    "token_endpoint_auth_method": "private_key_jwt",
    "redirect_uris": ["https://app.example.com/oauth/callback"],
    "post_logout_redirect_uris": ["https://app.example.com/logged-out"],
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "scope": "openid profile email",
    "require_pkce": True,
    "code_challenge_method": "S256",
    "id_token_signed_response_alg": "RS256",
    "access_token_lifetime": 600,
    "refresh_token_lifetime": 86400,
    "refresh_token_rotation": True,
    "dpop_bound_access_tokens": True,
    "allowed_cors_origins": ["https://app.example.com"],
}

DEMO_WEAK_METADATA = {
    "issuer": "http://idp.example.com",
    "authorization_endpoint": "http://idp.example.com/authorize",
    "token_endpoint": "https://idp.example.com/token",
    "jwks_uri": "https://idp.example.com/jwks",
    "response_types_supported": ["code", "token", "id_token token"],
    "grant_types_supported": ["authorization_code", "implicit", "password"],
    "id_token_signing_alg_values_supported": ["none", "HS256"],
    "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
    "code_challenge_methods_supported": ["plain"],
}

DEMO_REQUESTS = (
    "https://idp.example.com/authorize?response_type=token&client_id=weak-spa-001"
    "&redirect_uri=http://app.example.com/callback&scope=openid%20admin\n"
    "curl -X POST https://idp.example.com/token -d "
    "'grant_type=authorization_code&code=abc&client_id=x&client_secret=secret'\n"
)

DEMO_KEYCLOAK = {
    "clientId": "legacy-portal", "publicClient": True, "secret": "changeme",
    "redirectUris": ["*"], "webOrigins": ["*"], "implicitFlowEnabled": True,
    "directAccessGrantsEnabled": True, "standardFlowEnabled": True, "fullScopeAllowed": True,
    "attributes": {"access.token.lifespan": "7200", "post.logout.redirect.uris": "+"},
}

DEMO_EXPECT: Dict[str, List[str]] = {
    "weak-client":  ["OAX-R01", "OAX-R02", "OAX-R06", "OAX-P01", "OAX-G01", "OAX-G02", "OAX-G03",
                     "OAX-S01", "OAX-S02", "OAX-C01", "OAX-C02", "OAX-I01", "OAX-T01", "OAX-T02",
                     "OAX-T03", "OAX-X01", "OAX-L01"],
    "metadata":     ["OAX-M01", "OAX-M02", "OAX-M03", "OAX-M04", "OAX-M05", "OAX-M08", "OAX-M10"],
    "requests":     ["OAX-Q01", "OAX-Q02", "OAX-Q04", "OAX-G01", "OAX-C01", "OAX-Q07", "OAX-S02"],
    "keycloak":     ["OAX-R02", "OAX-S01", "OAX-G01", "OAX-G03", "OAX-X01", "OAX-C03", "OAX-T02",
                     "OAX-P01"],
}

SAMPLES: Dict[str, Tuple[str, str]] = {
    "weak-client.json":     ("registration", json.dumps(DEMO_WEAK_CLIENT, indent=2)),
    "hardened-client.json": ("registration", json.dumps(DEMO_HARDENED_CLIENT, indent=2)),
    "weak-openid-configuration.json": ("metadata", json.dumps(DEMO_WEAK_METADATA, indent=2)),
    "keycloak-client.json": ("keycloak", json.dumps(DEMO_KEYCLOAK, indent=2)),
    "requests.txt":         ("requests", DEMO_REQUESTS),
    "azure-manifest.json":  ("azure", json.dumps({
        "appId": "00000000-1111-2222-3333-444444444444", "displayName": "legacy-azure-app",
        "oauth2AllowImplicitFlow": True, "oauth2AllowIdTokenImplicitFlow": True,
        "allowPublicClient": True, "signInAudience": "AzureADandPersonalMicrosoftAccount",
        "replyUrlsWithType": [{"url": "http://contoso.example/signin-oidc", "type": "Web"},
                              {"url": "https://*.contoso.example/auth", "type": "Web"}],
        "passwordCredentials": [{"displayName": "prod", "endDateTime": "2299-12-31T00:00:00Z"}],
        "logoutUrl": "http://contoso.example/logout"}, indent=2)),
    "google-installed.json": ("google", json.dumps({"installed": {
        "client_id": "123-abc.apps.googleusercontent.com", "project_id": "demo-proj",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
        "client_secret": "GOCSPX-demoDemoDemoDemoDemo", "redirect_uris": ["http://localhost"]}},
        indent=2)),
    "application.yml":      ("spring", textwrap.dedent("""\
        spring:
          security:
            oauth2:
              client:
                registration:
                  partner:
                    client-id: partner-app
                    client-secret: test
                    authorization-grant-type: authorization_code
                    redirect-uri: http://partner.example.com/login/oauth2/code/partner
                    scope: openid, profile, admin
                    client-authentication-method: none
        """)),
    "settings.py":          ("django", textwrap.dedent("""\
        OAUTH2_PROVIDER = {
            "PKCE_REQUIRED": False,
            "ACCESS_TOKEN_EXPIRE_SECONDS": 86400,
            "ROTATE_REFRESH_TOKEN": False,
            "ALLOWED_REDIRECT_URI_SCHEMES": ["http", "https"],
            "OIDC_ENABLED": True,
        }
        CORS_ALLOW_ALL_ORIGINS = True
        """)),
    "authlib_app.py":       ("authlib", textwrap.dedent("""\
        oauth.register(
            name="github",
            client_id="Iv1.demo",
            client_secret="supersecret",
            access_token_url="https://github.com/login/oauth/access_token",
            authorize_url="https://github.com/login/oauth/authorize",
            client_kwargs={"scope": "repo admin:org"},
        )
        """)),
}

def run_demo(verbose: bool = True) -> int:
    """Self-test: audit built-in samples and confirm expected detections."""
    if verbose:
        print_header("OAuthX Self-Test (--demo)")
    missed: List[str] = []
    cases: List[Tuple[str, str, str]] = [
        ("weak-client", json.dumps(DEMO_WEAK_CLIENT), "auto"),
        ("metadata", json.dumps(DEMO_WEAK_METADATA), "auto"),
        ("requests", DEMO_REQUESTS, "auto"),
        ("keycloak", json.dumps(DEMO_KEYCLOAK), "auto"),
    ]
    total = sum(len(v) for v in DEMO_EXPECT.values()) + 2
    done = 0
    for name, text, fmt in cases:
        subs, pf = load_subjects(text, name, fmt)
        rep = audit_all(subs, pf, name)
        got = {x["rule"] for x in rep["findings"]}
        for rid in DEMO_EXPECT[name]:
            done += 1
            hit = rid in got
            if not hit:
                missed.append(name + ":" + rid)
            if verbose:
                mark = color("✔", C.GREEN) if hit else color("✘", C.RED)
                print(f"  {mark} {name:<12} {rid:<8} {RULES[rid]['title'][:52]}")
        if verbose:
            print(progress_bar(done, total, label=name + " grade " + rep["grade"]))
    # hardened client must not produce medium+ findings
    subs, pf = load_subjects(json.dumps(DEMO_HARDENED_CLIENT), "hardened", "auto")
    rep = audit_all(subs, pf, "hardened")
    bad = [x for x in rep["findings"] if sev_at_least(x["severity"], "medium")]
    done += 1
    if bad:
        missed += ["hardened:false-positive:" + x["rule"] for x in bad]
    if verbose:
        mark = color("✔", C.GREEN) if not bad else color("✘", C.RED)
        print(f"  {mark} hardened     no medium+ findings (grade {rep['grade']}, score {rep['score']})")
    # malformed input must not crash
    done += 1
    try:
        for junk in ("{\"redirect_uris\": [\"http://x\", ", "\x00\xff garbage", "[1,2,{", "", "{'a':}"):
            load_subjects(junk, "junk")
        tol = True
    except Exception as e:  # pragma: no cover
        tol = False
        missed.append("tolerance:" + str(e))
    if verbose:
        mark = color("✔", C.GREEN) if tol else color("✘", C.RED)
        print(f"  {mark} tolerance    malformed inputs handled without crash")
        print(progress_bar(done, total, label="complete"))
        print()
        if missed:
            err("Self-test FAILED — missed: " + ", ".join(missed))
        else:
            ok("Self-test passed — " + str(done) + " checks, all expected detections confirmed.")
    return 3 if missed else 0
