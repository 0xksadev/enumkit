"""HTTP fingerprinting and passive security-header/cookie auditing."""

from __future__ import annotations

import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .wordlists import BROWSER_UA

MAX_BODY = 262_144

# (header, severity, title, display name, cwe, reference, remediation)
SECURITY_HEADER_CHECKS: tuple[tuple[str, str, str, str, str, str, str], ...] = (
    (
        "content-security-policy",
        "medium",
        "Content-Security-Policy is missing",
        "Content-Security-Policy",
        "CWE-1021",
        "WSTG-CONF-07",
        "Define a restrictive Content-Security-Policy (e.g. default-src 'none' or 'self').",
    ),
    (
        "strict-transport-security",
        "medium",
        "Strict-Transport-Security is missing",
        "Strict-Transport-Security",
        "CWE-319",
        "WSTG-CONF-07",
        "Send Strict-Transport-Security with max-age >= 15552000 on HTTPS responses.",
    ),
    (
        "x-frame-options",
        "medium",
        "X-Frame-Options is missing",
        "X-Frame-Options",
        "CWE-1021",
        "WSTG-CONF-07",
        "Send X-Frame-Options: DENY (or SAMEORIGIN) and/or CSP frame-ancestors 'none'.",
    ),
    (
        "x-content-type-options",
        "low",
        "X-Content-Type-Options is missing",
        "X-Content-Type-Options",
        "CWE-693",
        "WSTG-CONF-07",
        "Send X-Content-Type-Options: nosniff.",
    ),
    (
        "referrer-policy",
        "low",
        "Referrer-Policy is missing",
        "Referrer-Policy",
        "CWE-200",
        "WSTG-CONF-07",
        "Send Referrer-Policy: no-referrer or strict-origin-when-cross-origin.",
    ),
    (
        "permissions-policy",
        "info",
        "Permissions-Policy is missing",
        "Permissions-Policy",
        "CWE-693",
        "WSTG-CONF-07",
        "Restrict browser features with Permissions-Policy (camera=(), microphone=(), geolocation=()).",
    ),
)

TECH_SIGNATURES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("WordPress", ("wp-content", "wp-includes")),
    ("Laravel", ("laravel_session", "xsrf-token")),
    ("Django", ("csrfmiddlewaretoken", "django")),
    ("Next.js", ("__next_data__",)),
    ("React", ("data-reactroot", "react-dom")),
    ("Angular", ("ng-version",)),
    ("Express", ("x-powered-by: express",)),
    ("PHP", ("x-powered-by: php", "phpsessid")),
    ("Flask", ("werkzeug",)),
    ("jQuery", ("jquery",)),
    ("Bootstrap", ("bootstrap.min.css", "bootstrap.bundle")),
    ("Nginx", ("server: nginx",)),
    ("Apache", ("server: apache",)),
    ("Cloudflare", ("cf-ray", "cloudflare")),
    ("OpenResty", ("server: openresty",)),
    ("IIS", ("microsoft-iis",)),
    ("Caddy", ("server: caddy",)),
)

REPORTED_HEADERS = frozenset(
    {
        "content-security-policy",
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "server",
        "x-powered-by",
        "location",
        "content-type",
    }
)


@dataclass
class RequestOptions:
    """Per-run settings for every outgoing HTTP request."""

    headers: dict[str, str] = field(default_factory=dict)
    proxy: str = ""
    verify_tls: bool = True
    delay: float = 0.0


class _Throttle:
    """Spaces requests at least *delay* seconds apart across all threads."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self, delay: float) -> None:
        if delay <= 0:
            return
        with self._lock:
            now = time.monotonic()
            sleep_for = self._next - now
            self._next = max(now, self._next) + delay
        if sleep_for > 0:
            time.sleep(sleep_for)


_THROTTLE = _Throttle()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_opener(follow_redirects: bool, options: RequestOptions) -> urllib.request.OpenerDirector:
    handlers: list = []
    if not follow_redirects:
        handlers.append(_NoRedirect)
    if options.proxy:
        handlers.append(urllib.request.ProxyHandler({"http": options.proxy, "https": options.proxy}))
    if not options.verify_tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)


def http_request(
    url: str,
    *,
    method: str = "GET",
    timeout: float = 8.0,
    follow_redirects: bool = False,
    max_body: int = MAX_BODY,
    headers: dict[str, str] | None = None,
    options: RequestOptions | None = None,
) -> dict:
    """Perform a single HTTP request, returning status/headers/body.

    Non-2xx responses (including 3xx when redirects are disabled) are returned
    as data rather than raised, so callers can audit them. Connection errors
    raise RuntimeError.
    """
    options = options or RequestOptions()
    req_headers = {"User-Agent": BROWSER_UA, "Accept": "*/*"}
    req_headers.update(options.headers)
    if headers:
        req_headers.update(headers)
    request = urllib.request.Request(url, method=method, headers=req_headers)
    opener = _build_opener(follow_redirects, options)
    _THROTTLE.wait(options.delay)

    status = 0
    resp_headers: list[tuple[str, str]] = []
    body = b""
    try:
        with opener.open(request, timeout=timeout) as response:
            status = int(response.status)
            resp_headers = list(response.headers.items())
            body = response.read(max_body)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        resp_headers = list(exc.headers.items()) if exc.headers else []
        try:
            body = exc.read(max_body)
        except Exception:  # noqa: BLE001 - body is best-effort for error responses
            body = b""
        finally:
            exc.close()
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise RuntimeError(f"request failed for {url}: {exc}") from exc

    return {"url": url, "status": status, "headers": resp_headers, "body": body}


def _finding(
    rule_id: str,
    severity: str,
    title: str,
    *,
    evidence: str,
    remediation: str,
    cwe: str = "",
    reference: str = "",
) -> dict:
    return {
        "id": rule_id,
        "severity": severity,
        "title": title,
        "evidence": evidence,
        "remediation": remediation,
        "cwe": cwe,
        "reference": reference,
    }


def _parse_set_cookie(raw: str) -> tuple[str, dict[str, str | bool]] | None:
    parts = [part.strip() for part in raw.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name = parts[0].split("=", 1)[0].strip()
    if not name:
        return None
    attrs: dict[str, str | bool] = {}
    for part in parts[1:]:
        if "=" in part:
            key, value = part.split("=", 1)
            attrs[key.strip().lower()] = value.strip()
        elif part:
            attrs[part.strip().lower()] = True
    return name, attrs


def audit_http(url: str, *, timeout: float = 8.0, options: RequestOptions | None = None) -> dict:
    """Fetch *url* and return fingerprint data plus security findings."""
    response = http_request(
        url, follow_redirects=True, timeout=timeout, max_body=MAX_BODY, options=options
    )
    headers: dict[str, str] = {}
    set_cookies: list[str] = []
    for key, value in response["headers"]:
        lower = key.lower()
        if lower == "set-cookie":
            set_cookies.append(value)
        else:
            headers[lower] = value

    body_text = response["body"].decode("utf-8", "replace")
    is_https = url.lower().startswith("https://")
    findings: list[dict] = []

    for header, severity, title, display, cwe, reference, remediation in SECURITY_HEADER_CHECKS:
        if header == "strict-transport-security" and not is_https:
            # HSTS is ignored by browsers on plain HTTP, so its absence is not a finding.
            continue
        value = headers.get(header)
        safe_id = header.replace("-", "_")
        if value is None:
            findings.append(
                _finding(
                    f"headers.missing_{safe_id}",
                    severity,
                    title,
                    evidence=f"Response from {url} does not include the {display} header.",
                    remediation=remediation,
                    cwe=cwe,
                    reference=reference,
                )
            )
            continue
        if header == "x-content-type-options" and value.strip().lower() != "nosniff":
            findings.append(
                _finding(
                    "headers.weak_x_content_type_options",
                    "low",
                    "X-Content-Type-Options has an unexpected value",
                    evidence=f"{display}: {value}",
                    remediation="Set X-Content-Type-Options to exactly 'nosniff'.",
                    cwe=cwe,
                    reference=reference,
                )
            )
        elif header == "x-frame-options" and value.strip().upper() not in ("DENY", "SAMEORIGIN"):
            findings.append(
                _finding(
                    "headers.weak_x_frame_options",
                    "low",
                    "X-Frame-Options has an unexpected value",
                    evidence=f"{display}: {value}",
                    remediation="Use DENY or SAMEORIGIN (and prefer CSP frame-ancestors).",
                    cwe=cwe,
                    reference=reference,
                )
            )
        elif header == "strict-transport-security":
            match = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
            if not match or int(match.group(1)) < 15_552_000:
                findings.append(
                    _finding(
                        "headers.weak_hsts_max_age",
                        "low",
                        "HSTS max-age is too short or missing",
                        evidence=f"{display}: {value}",
                        remediation="Use max-age of at least 15552000 (180 days).",
                        cwe=cwe,
                        reference=reference,
                    )
                )
        elif header == "content-security-policy" and "unsafe-inline" in value.lower():
            findings.append(
                _finding(
                    "headers.csp_unsafe_inline",
                    "low",
                    "Content-Security-Policy allows 'unsafe-inline'",
                    evidence=f"{display}: {value[:160]}",
                    remediation="Remove 'unsafe-inline' and use nonces or hashes for scripts/styles.",
                    cwe=cwe,
                    reference=reference,
                )
            )

    cookie_summaries: list[dict] = []
    for index, raw in enumerate(set_cookies):
        parsed = _parse_set_cookie(raw)
        if not parsed:
            continue
        name, attrs = parsed
        cookie_summaries.append(
            {
                "name": name or f"<unnamed:{index}>",
                "secure": "secure" in attrs,
                "httponly": "httponly" in attrs,
                "samesite": str(attrs.get("samesite", "")) if "samesite" in attrs else "",
            }
        )
        if not name:
            continue
        if "secure" not in attrs:
            findings.append(
                _finding(
                    "cookie.missing_secure",
                    "medium",
                    f"Cookie '{name}' is missing the Secure attribute",
                    evidence=f"Set-Cookie for '{name}' has no Secure attribute.",
                    remediation="Add the Secure attribute so the cookie is only sent over HTTPS.",
                    cwe="CWE-614",
                    reference="WSTG-SESS-02",
                )
            )
        if "httponly" not in attrs:
            findings.append(
                _finding(
                    "cookie.missing_httponly",
                    "medium",
                    f"Cookie '{name}' is missing the HttpOnly attribute",
                    evidence=f"Set-Cookie for '{name}' has no HttpOnly attribute.",
                    remediation="Add HttpOnly so client-side scripts cannot read the cookie.",
                    cwe="CWE-1004",
                    reference="WSTG-SESS-02",
                )
            )
        if "samesite" not in attrs:
            findings.append(
                _finding(
                    "cookie.missing_samesite",
                    "low",
                    f"Cookie '{name}' is missing the SameSite attribute",
                    evidence=f"Set-Cookie for '{name}' has no SameSite attribute.",
                    remediation="Add SameSite=Lax or SameSite=Strict to limit cross-site sending.",
                    cwe="CWE-1275",
                    reference="WSTG-SESS-02",
                )
            )

    combined = (
        " ".join(f"{key}: {value}" for key, value in response["headers"]).lower()
        + " "
        + body_text[:65_536].lower()
    )
    technologies = sorted(
        {name for name, markers in TECH_SIGNATURES if any(marker in combined for marker in markers)}
    )

    title = ""
    match = re.search(r"<title[^>]*>(.*?)</title>", body_text, re.IGNORECASE | re.DOTALL)
    if match:
        title = re.sub(r"\s+", " ", match.group(1)).strip()[:120]

    server = headers.get("server", "")
    powered_by = headers.get("x-powered-by", "")
    if any(ch.isdigit() for ch in server + powered_by):
        findings.append(
            _finding(
                "info.version_disclosure",
                "info",
                "Technology version disclosed in response headers",
                evidence="; ".join(
                    part for part in (f"Server: {server}" if server else "", f"X-Powered-By: {powered_by}" if powered_by else "") if part
                ),
                remediation="Remove or minimise version banners (e.g. server_tokens off in nginx).",
                cwe="CWE-200",
                reference="WSTG-INFO-02",
            )
        )

    return {
        "url": response["url"],
        "status": response["status"],
        "is_https": is_https,
        "title": title,
        "server": server,
        "powered_by": powered_by,
        "technologies": technologies,
        "headers": {key: headers[key] for key in sorted(headers) if key in REPORTED_HEADERS},
        "cookies": cookie_summaries,
        "findings": findings,
    }
