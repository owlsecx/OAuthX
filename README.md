<h1 align="center">🦉 OAuthX</h1>

<p align="center"><b>Offline OAuth 2.0 / OpenID Connect Configuration Auditor</b><br/>
provider metadata · client registration · redirect URIs · PKCE · grants · tokens</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OWeb"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OAuthX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Assess only OAuth / OIDC deployments you are authorised to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OAuthX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OAuthX reads OAuth 2.0 / OpenID Connect configuration **offline** — authorization
server metadata, client registrations, framework configs, redirect-URI lists and
captured authorize/token requests — and reports misconfigurations against
RFC 9700 (the OAuth Security BCP), RFC 6819, RFC 7636, RFC 8252 and OIDC Core.
It gives each subject an A…F grade and a prioritised fix list. It stays offline:
the network is used only when you explicitly ask with `--fetch`.

---

---

## 💭 Why I built this

OAuth problems rarely show up as a crash — they show up as a wildcard
`redirect_uri` someone added "temporarily", a public SPA that still ships a
client secret, or a Keycloak client with the implicit flow left on. Those live
in a dozen different file formats (Keycloak exports, Azure manifests, Spring
`application.yml`, Django settings…) and no two look alike. I wanted one tool
that reads whatever export I happen to have, normalises it, and tells me which
of the well-known OAuth footguns are present — without logging into anything or
sending the config to a cloud service. That is OAuthX.

— Khaled.s.Haddad

---

---

## ✨ Features

- **Offline & read-only** — no network except the opt-in `--fetch`
- **Tolerant JSON loader** — BOM, comments, trailing commas, single quotes,
  embedded fragments and truncated documents; it never crashes on bad input
- **Provider metadata** audit (`/.well-known/openid-configuration`, RFC 8414):
  http endpoints, `alg=none`, PKCE advertisement, implicit/password grants,
  mix-up (RFC 9207), PAR, missing fields
- **Client registration** audit (RFC 7591 / OIDC DCR) plus adapters for
  **Keycloak** (client & realm export), **Azure AD / Entra** manifests,
  **Google** `client_secrets.json`, **Spring Security** (properties / YAML),
  **Django OAuth Toolkit** and **Authlib** `register()` calls
- **Redirect-URI analyzer** — http, wildcards/patterns, loopback in production,
  fragments, open-redirect-style forwarders, tunnel hosts, custom schemes
- **Request-sample analyzer** — authorize URLs / token requests for `state`,
  `nonce`, PKCE, `response_type`, secrets in the URL
- Checks for PKCE, grants/response types, client secrets, auth methods, scopes,
  token lifetimes & rotation, ID-token signing and CORS / web origins
- 50+ rules mapped to RFC 9700 / RFC 6819 / RFC 7636 / OIDC Core and CWE
- Weighted score + A…F grade, severity filter, CI gate (`--fail-on`)
- Export to **TXT / Markdown / JSON / CSV / SARIF 2.1.0**
- `--scan` walks a directory and audits every OAuth-looking config it finds
- `--demo` self-test with expected detections; interactive menu with no arguments

---

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OAuthX` from the
[v1.0 release](https://github.com/owlsecx/OAuthX/releases/tag/v1.0):

```bash
chmod +x OAuthX
./OAuthX
```

**From source:**

```bash
git clone https://github.com/owlsecx/OAuthX.git
cd OAuthX
python3 -m oauthx --help
```

---

## 🚀 Usage

```bash
OAuthX                                          # interactive menu
OAuthX --demo                                   # self-test
OAuthX --metadata openid-configuration.json     # audit provider metadata
OAuthX --client keycloak-client.json            # audit a client (auto-detected)
OAuthX --config application.yml --config settings.py
OAuthX --uris redirect_uris.txt --env production
OAuthX --requests captured.txt                  # authorize/token request samples
OAuthX --scan ./configs --format sarif -o oauthx.sarif
OAuthX --fetch https://accounts.example.com --fail-on high
OAuthX --list-rules
```

`--fail-on <severity>` exits with code `2` when a finding at or above that
severity is present, which makes it usable in CI. Exit codes: `0` ok, `1` error,
`2` fail-on threshold hit, `3` self-test missed a detection.

`--fetch` is the only option that touches the network: a single HTTPS GET of the
discovery document. Settings are stored in `~/OAuthX/config.json`.

---

Run `python3 -m oauthx` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
oauthx/
oauthx/__init__.py
oauthx/__main__.py
oauthx/adapters.py
oauthx/audit.py
oauthx/checks.py
oauthx/cli.py
oauthx/config.py
oauthx/constants.py
oauthx/detect.py
oauthx/export.py
oauthx/fetch.py
oauthx/interactive.py
oauthx/menu.py
oauthx/model.py
oauthx/parsing.py
oauthx/report.py
oauthx/rules.py
oauthx/samples.py
oauthx/save.py
oauthx/ui.py
```

---

## 🔍 Transparency

OAuthX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OAuthX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
