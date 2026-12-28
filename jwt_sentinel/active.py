"""Opt-in, low-impact JWT bearer-token endpoint comparison."""
from __future__ import annotations
import ipaddress
from dataclasses import asdict
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
from .core import Finding, JWTError

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def _request(url: str, token: str | None, timeout: float):
    headers = {"User-Agent": "JWT-Sentinel/0.2.0", "Accept": "application/json, */*"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    req = Request(url, headers=headers, method="GET")
    opener = build_opener(_NoRedirect)
    try:
        response = opener.open(req, timeout=timeout)
        status = response.status
        body = response.read(65537)
    except HTTPError as exc:
        status = exc.code
        body = exc.read(65537)
    except (URLError, TimeoutError, OSError) as exc:
        raise JWTError(f"Endpoint request failed: {exc}") from exc
    return status, body[:65536]

def compare_endpoint(url: str, token: str, timeout: float = 8.0) -> dict:
    """Compare unauthenticated and bearer-authenticated GET responses.

    Sends exactly two GET requests to the exact user-supplied URL. Redirects
    are not followed and response bodies are not retained in the report.
    """
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise JWTError("Target must be an absolute HTTP(S) URL without embedded credentials")
    if parsed.scheme == "http":
        try:
            loopback = ipaddress.ip_address(parsed.hostname).is_loopback
        except ValueError:
            loopback = parsed.hostname.lower() == "localhost"
        if not loopback:
            raise JWTError("Refusing to send a bearer token over plain HTTP; use HTTPS (HTTP is allowed only for localhost labs)")
    if not token or any(c in token for c in "\r\n"):
        raise JWTError("A non-empty single-line JWT is required")
    if timeout < 1 or timeout > 15:
        raise JWTError("Timeout must be between 1 and 15 seconds")
    baseline_status, baseline_body = _request(url, None, timeout)
    token_status, token_body = _request(url, token, timeout)
    findings = []
    if token_status == baseline_status and token_body == baseline_body:
        findings.append(Finding("API-AUTH-NO-DIFFERENCE", "medium", "No observable response difference",
            "The unauthenticated and bearer-token requests returned identical status and body. This is an indicator only; endpoint semantics may make identical responses expected."))
    elif token_status in (401, 403):
        findings.append(Finding("API-AUTH-REJECTED", "info", "Bearer token was rejected",
            f"The endpoint returned HTTP {token_status} for the supplied token."))
    else:
        findings.append(Finding("API-AUTH-RESPONSE-DIFFERS", "info", "Bearer request differs from baseline",
            f"Unauthenticated status: {baseline_status}; bearer status: {token_status}. A response difference does not by itself prove authorization correctness."))
    return {"target": url, "method": "GET", "baseline_status": baseline_status,
            "bearer_status": token_status, "body_comparison": "different" if baseline_body != token_body else "identical",
            "findings": [asdict(x) for x in findings],
            "limitations": "Two GET requests only. No redirects followed. No response bodies retained. Interpret results manually."}
