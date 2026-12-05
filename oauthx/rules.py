"""The OAuthX rule catalogue and the finding() factory.

Each rule is id → dict(title, category, severity, refs, cwe, fix, desc),
mapped to RFC 9700 (OAuth 2.0 Security BCP), RFC 6819, RFC 7636, RFC 8252,
OIDC Core and CWE.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .constants import _SEV_RANK

RULES: Dict[str, Dict[str, Any]] = {}


def _rule(rid: str, category: str, severity: str, title: str, refs: List[str],
          cwe: str, fix: str, desc: str = "") -> None:
    RULES[rid] = {"id": rid, "category": category, "severity": severity,
                  "title": title, "refs": refs, "cwe": cwe, "fix": fix,
                  "desc": desc or title}


# ── redirect URIs ──
_rule("OAX-R01", "redirect", "high", "redirect_uri uses plain http://",
      ["RFC 9700 §4.1", "RFC 6819 §5.1.1", "OIDC Core §3.1.2.1"], "CWE-319",
      "Register only https:// redirect URIs; plain http is acceptable solely for "
      "loopback redirects of native apps (RFC 8252 §7.3).",
      "Authorization codes and tokens delivered over http can be sniffed or altered in transit.")
_rule("OAX-R02", "redirect", "critical", "Wildcard / pattern redirect_uri",
      ["RFC 9700 §2.1", "RFC 9700 §4.1.1", "RFC 6819 §5.2.3.5"], "CWE-601",
      "Use exact string matching for redirect URIs. Register every full URI explicitly "
      "instead of wildcards, glob patterns or bare domains.",
      "Pattern matching lets an attacker steer codes/tokens to a URI they control (open redirector).")
_rule("OAX-R03", "redirect", "medium", "Loopback / localhost redirect in production client",
      ["RFC 9700 §4.1", "RFC 8252 §7.3"], "CWE-1188",
      "Remove localhost / 127.0.0.1 redirect URIs from production web clients; keep "
      "development redirects on a separate dev-only client registration.",
      "Any local process listening on that port can capture the authorization response.")
_rule("OAX-R04", "redirect", "medium", "redirect_uri contains a fragment or userinfo",
      ["RFC 6749 §3.1.2", "RFC 9700 §4.1"], "CWE-20",
      "Redirect URIs MUST NOT include a fragment (#) and should never include user:pass@ "
      "userinfo; register the plain absolute URI.",
      "Fragments are forbidden by RFC 6749 and userinfo enables host-confusion parsing bugs.")
_rule("OAX-R05", "redirect", "low", "Native app custom scheme is not reverse-DNS",
      ["RFC 8252 §7.1", "RFC 9700 §4.1"], "CWE-939",
      "Use a reverse-domain private-use URI scheme (com.example.app:/cb) or, better, "
      "claimed https (App Links / Universal Links) redirects.",
      "Short custom schemes (myapp://) can be claimed by a malicious app on the same device.")
_rule("OAX-R06", "redirect", "medium", "redirect_uri points to an open-redirect style endpoint",
      ["RFC 9700 §4.1.1", "RFC 9700 §4.11"], "CWE-601",
      "Do not register redirect URIs that themselves forward to a URL taken from a query "
      "parameter (?next= / ?url= / ?return=).",
      "Chaining a legitimate redirect URI with an open redirector leaks codes via Referer/Location.")
_rule("OAX-R07", "redirect", "high", "No redirect_uri registered (any URI accepted?)",
      ["RFC 9700 §2.1", "RFC 6749 §3.1.2.2"], "CWE-601",
      "Register at least one exact redirect URI; servers must reject authorization "
      "requests whose redirect_uri is not pre-registered.",
      "Clients without registered redirect URIs often fall back to accepting any URI.")
_rule("OAX-R08", "redirect", "low", "redirect_uri uses IP literal / non-standard port",
      ["RFC 9700 §4.1"], "CWE-1188",
      "Prefer stable DNS names on 443 for production redirect URIs.",
      "IP literal redirect URIs are brittle and frequently indicate leftover test settings.")

# ── PKCE ──
_rule("OAX-P01", "pkce", "high", "PKCE not enforced for authorization code flow",
      ["RFC 9700 §2.1.1", "RFC 7636", "RFC 6819 §4.4.1.1"], "CWE-345",
      "Require PKCE with code_challenge_method=S256 for every client using the "
      "authorization code grant (public AND confidential).",
      "Without PKCE, stolen or injected authorization codes can be redeemed (code injection).")
_rule("OAX-P02", "pkce", "medium", "PKCE 'plain' challenge method allowed / used",
      ["RFC 7636 §4.2", "RFC 9700 §2.1.1"], "CWE-327",
      "Use code_challenge_method=S256 only; disable the plain transformation.",
      "With 'plain' the verifier equals the challenge, so an observed challenge suffices.")

# ── grants / response types ──
_rule("OAX-G01", "grant", "high", "Implicit grant enabled (response_type=token)",
      ["RFC 9700 §2.1.2", "RFC 6819 §4.4.2"], "CWE-522",
      "Disable the implicit grant. Use authorization code + PKCE, including for SPAs.",
      "Access tokens in the URL fragment leak via history, Referer, logs and injection.")
_rule("OAX-G02", "grant", "medium", "Hybrid / id_token response types enabled",
      ["RFC 9700 §2.1.2", "OIDC Core §3.3"], "CWE-522",
      "Prefer response_type=code. If hybrid is required, ensure nonce and c_hash/at_hash validation.",
      "Hybrid flows issue tokens via the front channel and widen the attack surface.")
_rule("OAX-G03", "grant", "high", "Resource Owner Password Credentials grant enabled",
      ["RFC 9700 §2.4", "RFC 6819 §4.4.3"], "CWE-522",
      "Disable the password grant; migrate to authorization code + PKCE or device flow.",
      "ROPC exposes user credentials to the client and defeats MFA / phishing resistance.")
_rule("OAX-G04", "grant", "medium", "client_credentials / service account on public client",
      ["RFC 6749 §4.4", "RFC 9700 §2.5"], "CWE-284",
      "Only confidential clients may use client_credentials; disable service accounts on "
      "public clients.",
      "A public client cannot keep a secret, so machine-to-machine grants become free for anyone.")
_rule("OAX-G05", "grant", "low", "Device authorization grant enabled",
      ["RFC 8628 §5", "RFC 9700 §4.15"], "CWE-1021",
      "Enable the device grant only for input-constrained devices; short user_code lifetime.",
      "Device flow is a known phishing vector (device-code phishing).")
_rule("OAX-G06", "grant", "info", "Token exchange / JWT bearer grant enabled",
      ["RFC 8693", "RFC 7523"], "CWE-284",
      "Restrict token-exchange and assertion grants to trusted confidential clients and audiences.",
      "Assertion/exchange grants allow impersonation if policies are too loose.")

# ── secrets ──
_rule("OAX-S01", "secret", "critical", "client_secret present in public / native / SPA client",
      ["RFC 9700 §2.5", "RFC 6749 §2.1", "RFC 8252 §8.5"], "CWE-798",
      "Public clients cannot keep secrets. Remove the secret, register the client as public "
      "and rely on PKCE (or use a backend-for-frontend).",
      "Secrets shipped in mobile binaries or JavaScript are trivially extracted.")
_rule("OAX-S02", "secret", "high", "Weak / placeholder client_secret",
      ["RFC 6749 §10.10", "RFC 6819 §5.1.4.2.2"], "CWE-521",
      "Generate a random secret of at least 32 bytes from a CSPRNG, or move to private_key_jwt.",
      "Short or dictionary secrets can be guessed or brute forced against the token endpoint.")
_rule("OAX-S03", "secret", "medium", "Plaintext client_secret stored in configuration",
      ["RFC 6819 §5.1.4.1.3"], "CWE-312",
      "Load secrets from a vault or environment variable instead of committing them in config files.",
      "Secrets in config files end up in VCS, backups and container images.")
_rule("OAX-S04", "secret", "low", "Client secret never expires",
      ["RFC 7591 §3.2.1", "RFC 6819 §5.1.4.2"], "CWE-324",
      "Set a client_secret_expires_at / credential end date and rotate secrets regularly.",
      "Non-expiring secrets stay valid long after leakage.")

# ── client authentication ──
_rule("OAX-A01", "auth", "high", "token_endpoint_auth_method=none on confidential client",
      ["RFC 9700 §2.5", "OIDC Core §9"], "CWE-306",
      "Confidential clients must authenticate (private_key_jwt, tls_client_auth, or "
      "client_secret_basic as a minimum).",
      "Without client authentication any party holding a code/refresh token can redeem it.")
_rule("OAX-A02", "auth", "low", "Shared-secret client authentication (consider asymmetric)",
      ["RFC 9700 §2.5", "RFC 7523 §2.2", "RFC 8705"], "CWE-1390",
      "Prefer private_key_jwt or mTLS (tls_client_auth) over client_secret_basic/post.",
      "Asymmetric client auth avoids sharing secrets with the authorization server.")
_rule("OAX-A03", "auth", "medium", "client_secret_jwt / HMAC client assertion",
      ["RFC 7523", "OIDC Core §9"], "CWE-327",
      "Use private_key_jwt rather than client_secret_jwt; HMAC assertions still rely on a shared secret.",
      "client_secret_jwt requires the AS to store the plaintext secret.")

# ── scopes ──
_rule("OAX-C01", "scope", "medium", "Overly broad / privileged scope requested or allowed",
      ["RFC 9700 §2.3", "RFC 6819 §5.1.5.1"], "CWE-250",
      "Apply least privilege: request only the scopes required, split admin APIs into "
      "separate clients and use audience-restricted tokens.",
      "Broad scopes amplify the impact of any token leakage.")
_rule("OAX-C02", "scope", "medium", "offline_access granted to public / browser client",
      ["RFC 9700 §2.2.2", "OIDC Core §11"], "CWE-613",
      "Avoid long-lived refresh tokens for SPAs; if needed, enforce rotation or sender-constraining.",
      "Refresh tokens in a browser can be exfiltrated by XSS and replayed indefinitely.")
_rule("OAX-C03", "scope", "low", "Full scope allowed (no scope restriction)",
      ["RFC 9700 §2.3"], "CWE-250",
      "Disable 'full scope allowed' and map only required roles/scopes to the client.",
      "Tokens will carry every role the user holds, not just those the client needs.")

# ── request parameters ──
_rule("OAX-Q01", "request", "high", "Authorization request lacks state (and PKCE)",
      ["RFC 9700 §2.1", "RFC 6749 §10.12", "RFC 6819 §4.4.1.8"], "CWE-352",
      "Send an unguessable per-request state (or rely on PKCE) and validate it on callback.",
      "Missing CSRF protection allows login CSRF / authorization response injection.")
_rule("OAX-Q02", "request", "medium", "OIDC request without nonce",
      ["OIDC Core §3.1.2.1", "OIDC Core §15.5.2", "RFC 9700 §4.5.3"], "CWE-294",
      "Include a random nonce in every OIDC authentication request and validate it in the ID token.",
      "Without nonce, ID tokens can be replayed / injected.")
_rule("OAX-Q03", "request", "high", "Secret or token transmitted in URL query",
      ["RFC 9700 §4.3", "RFC 6750 §2.3", "RFC 6819 §5.1.1"], "CWE-598",
      "Never place client_secret, access_token or password in URLs; use the Authorization "
      "header or POST body.",
      "URL parameters leak via logs, proxies, browser history and Referer.")
_rule("OAX-Q04", "request", "medium", "Authorization request carries redirect_uri over http",
      ["RFC 9700 §4.1"], "CWE-319",
      "Use https redirect URIs in authorization requests.",
      "The authorization response will traverse an unencrypted channel.")
_rule("OAX-Q05", "request", "low", "response_mode leaks tokens in query",
      ["OAuth 2.0 Multiple Response Types §2.1", "RFC 9700 §4.3"], "CWE-598",
      "Never combine token-bearing response types with response_mode=query; prefer form_post / JARM.",
      "Tokens in the query string end up in server logs and Referer headers.")
_rule("OAX-Q06", "request", "info", "Token request uses password grant",
      ["RFC 9700 §2.4"], "CWE-522",
      "Replace the password grant with authorization code + PKCE.",
      "Observed sample request uses grant_type=password.")
_rule("OAX-Q07", "request", "medium", "Token request lacks code_verifier",
      ["RFC 7636 §4.5", "RFC 9700 §2.1.1"], "CWE-345",
      "Send code_verifier with every authorization_code token request.",
      "Authorization code redeemed without PKCE verifier.")

# ── tokens ──
_rule("OAX-T01", "token", "medium", "Refresh token rotation disabled",
      ["RFC 9700 §2.2.2", "RFC 9700 §4.14.2", "RFC 6819 §5.2.2.3"], "CWE-613",
      "Enable refresh-token rotation (one-time use) or sender-constrain refresh tokens (DPoP / mTLS).",
      "A stolen refresh token remains usable without detection.")
_rule("OAX-T02", "token", "medium", "Long-lived access token",
      ["RFC 9700 §2.2", "RFC 6819 §5.1.5.3"], "CWE-613",
      "Keep access token lifetime short (5–60 minutes) and use refresh tokens for longevity.",
      "Long-lived bearer tokens increase the window of abuse after leakage.")
_rule("OAX-T03", "token", "low", "Long-lived / non-expiring refresh token",
      ["RFC 9700 §4.14", "RFC 6819 §5.2.2.1"], "CWE-613",
      "Bound refresh token lifetime (absolute and idle) and revoke on logout / password change.",
      "Non-expiring refresh tokens provide indefinite access.")
_rule("OAX-T04", "token", "info", "Access tokens not sender-constrained",
      ["RFC 9700 §2.2.1", "RFC 9449", "RFC 8705"], "CWE-294",
      "Consider DPoP (RFC 9449) or mTLS-bound tokens (RFC 8705) for high-value APIs.",
      "Bearer tokens can be replayed by anyone who obtains them.")

# ── id token ──
_rule("OAX-I01", "idtoken", "critical", "ID token signing alg 'none'",
      ["OIDC Core §2", "OIDC Core §10.1", "RFC 8725 §3.1"], "CWE-347",
      "Require signed ID tokens (RS256 / ES256 / PS256); reject alg=none everywhere.",
      "Unsigned ID tokens can be forged by anyone.")
_rule("OAX-I02", "idtoken", "high", "Symmetric (HS*) ID token signing for public client",
      ["OIDC Core §10.1", "RFC 8725 §3.5"], "CWE-321",
      "Public clients must use asymmetric ID token algorithms (RS256/ES256); HS* uses the "
      "client secret as the MAC key, which a public client cannot protect.",
      "With HS256 the verification key equals the signing key.")

# ── CORS ──
_rule("OAX-X01", "cors", "medium", "Wildcard CORS / web origin",
      ["RFC 9700 §4.12", "RFC 6819 §5.1.1"], "CWE-942",
      "List explicit https origins only; never '*' on token, userinfo or registration endpoints.",
      "Any website can call token-related endpoints from a victim's browser.")
_rule("OAX-X02", "cors", "low", "http:// web origin allowed",
      ["RFC 9700 §4.12"], "CWE-319",
      "Allow only https origins in production.",
      "Plain-http origins can be impersonated by network attackers.")

# ── logout ──
_rule("OAX-L01", "logout", "medium", "Insecure post_logout_redirect_uri",
      ["OIDC RP-Initiated Logout §2", "RFC 9700 §4.1"], "CWE-601",
      "Register exact https post_logout_redirect_uris; no wildcards, no http (except loopback dev).",
      "Loose logout redirects act as open redirectors for phishing.")

# ── provider ──
_rule("OAX-M01", "provider", "high", "Provider endpoint not served over https",
      ["RFC 8414 §2", "OIDC Discovery §3", "RFC 9700 §4.1"], "CWE-319",
      "All issuer, authorization, token, userinfo and jwks endpoints MUST be https.",
      "Metadata or token traffic over http allows interception and metadata tampering.")
_rule("OAX-M02", "provider", "critical", "Provider accepts 'none' signing algorithm",
      ["OIDC Discovery §3", "RFC 8725 §3.1"], "CWE-347",
      "Remove 'none' from id_token_signing_alg_values_supported (and request_object algs).",
      "Clients may be tricked into accepting unsigned tokens.")
_rule("OAX-M03", "provider", "medium", "Provider does not advertise PKCE S256",
      ["RFC 8414 §2", "RFC 9700 §2.1.1"], "CWE-345",
      "Advertise code_challenge_methods_supported: [\"S256\"] and enforce it.",
      "Clients cannot discover / rely on PKCE support.")
_rule("OAX-M04", "provider", "low", "Provider advertises implicit / hybrid response types",
      ["RFC 9700 §2.1.2"], "CWE-522",
      "Restrict response_types_supported to 'code' unless legacy clients require otherwise.",
      "Front-channel token issuance remains available to clients.")
_rule("OAX-M05", "provider", "medium", "Provider advertises password grant",
      ["RFC 9700 §2.4"], "CWE-522",
      "Remove 'password' from grant_types_supported.",
      "ROPC remains available to clients.")
_rule("OAX-M06", "provider", "medium", "Issuer mismatch / mix-up defence missing",
      ["RFC 9700 §4.4", "RFC 9207"], "CWE-346",
      "Ensure 'issuer' matches the discovery URL origin and support "
      "authorization_response_iss_parameter_supported (RFC 9207).",
      "Multi-AS clients are exposed to mix-up attacks.")
_rule("OAX-M07", "provider", "info", "Pushed Authorization Requests not required",
      ["RFC 9126", "RFC 9700 §2.1"], "CWE-345",
      "Consider supporting / requiring PAR (pushed_authorization_request_endpoint).",
      "PAR protects authorization request integrity and confidentiality.")
_rule("OAX-M08", "provider", "low", "Provider allows unauthenticated token endpoint ('none')",
      ["RFC 9700 §2.5"], "CWE-306",
      "Allow 'none' only for registered public clients and pair it with mandatory PKCE.",
      "token_endpoint_auth_methods_supported includes 'none'.")
_rule("OAX-M09", "provider", "medium", "Required metadata missing",
      ["RFC 8414 §2", "OIDC Discovery §3"], "CWE-1059",
      "Publish issuer, authorization_endpoint, token_endpoint, jwks_uri and response_types_supported.",
      "Incomplete metadata leads clients to unsafe defaults.")
_rule("OAX-M10", "provider", "low", "Only symmetric ID token algorithms advertised",
      ["OIDC Discovery §3", "RFC 8725"], "CWE-327",
      "Advertise RS256 (required by OIDC) and ES256 / PS256.",
      "Public clients cannot validate HS* ID tokens securely.")

# ── parse ──
_rule("OAX-Z01", "parse", "info", "Input could not be fully parsed",
      [], "CWE-20", "Check that the file is valid JSON / YAML / properties.",
      "The tolerant parser recovered only partial data.")


def finding(rid: str, subject: str, evidence: str = "", detail: str = "",
            severity: Optional[str] = None) -> Dict[str, Any]:
    r = RULES.get(rid, RULES["OAX-Z01"])
    sev = severity if severity in _SEV_RANK else r["severity"]
    return {
        "rule": r["id"], "category": r["category"], "severity": sev,
        "title": r["title"], "subject": subject, "evidence": evidence[:300],
        "detail": detail or r["desc"], "fix": r["fix"], "refs": list(r["refs"]),
        "cwe": r["cwe"],
    }
