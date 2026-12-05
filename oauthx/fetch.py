"""Optional HTTPS fetch of a well-known metadata document (only with --fetch)."""

from __future__ import annotations

import re
import ssl
import urllib.error
import urllib.request
from typing import Optional, Tuple

from .config import CONFIG, _DEFAULT_UA


def well_known_url(url: str) -> str:
    u = url.strip()
    if not re.match(r"^https?://", u, re.I):
        u = "https://" + u
    if "/.well-known/" in u:
        return u
    return u.rstrip("/") + "/.well-known/openid-configuration"

def fetch_metadata(url: str, timeout: Optional[float] = None) -> Tuple[Optional[str], str, Optional[str]]:
    """GET a well-known document over HTTPS. Returns (text, final_url, error)."""
    target = well_known_url(url)
    if not target.lower().startswith("https://"):
        return None, target, "refusing non-HTTPS fetch (metadata must be served over TLS)"
    ctx = ssl.create_default_context()
    if not CONFIG.get("verify_tls", True):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(target, headers={"User-Agent": CONFIG.get("user_agent", _DEFAULT_UA),
                                                  "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout or CONFIG.get("fetch_timeout", 8.0),
                                    context=ctx) as r:
            data = r.read(2 * 1024 * 1024)
            return data.decode("utf-8", "replace"), r.geturl(), None
    except urllib.error.HTTPError as e:
        return None, target, "HTTP " + str(e.code) + " " + str(e.reason)
    except urllib.error.URLError as e:
        return None, target, "network error: " + str(e.reason)
    except (ssl.SSLError, OSError, ValueError) as e:
        return None, target, type(e).__name__ + ": " + str(e)
