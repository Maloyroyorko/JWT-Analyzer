"""Opt-in, low-impact JWT verifier probes against an explicitly authorized endpoint."""
from __future__ import annotations
import ipaddress, hashlib, json
from dataclasses import asdict
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
from .core import Finding, JWTError, b64url_encode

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
    body = body[:65536]
    return {"status": status, "body_sha256": hashlib.sha256(body).hexdigest()}

def _unsigned_variant(token: str) -> str:
    try:
        _, payload, _ = token.split(".")
        claims = json.loads(__import__("base64").urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except Exception as exc:
        raise JWTError("Cannot construct unsigned-token probe from this token") from exc
    header = b64url_encode(json.dumps({"alg":"none","typ":"JWT"},separators=(",",":")).encode())
    body = b64url_encode(json.dumps(claims,separators=(",",":")).encode())
    return header + "." + body + "."

def _tampered_variant(token: str) -> str | None:
    parts = token.split(".")
    if len(parts) != 3 or not parts[2]:
        return None
    sig = parts[2]
    replacement = "A" if sig[0] != "A" else "B"
    return parts[0] + "." + parts[1] + "." + replacement + sig[1:]

def compare_endpoint(url: str, token: str, timeout: float = 8.0) -> dict:
    """Perform bounded GET-only checks: no auth, supplied token, bad signature, alg=none.

    Requests go only to the exact configured URL; redirects are disabled and response
    bodies are reduced to SHA-256 fingerprints and discarded.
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

    baseline = _request(url, None, timeout)
    supplied = _request(url, token, timeout)
    cases = {"no_token": baseline, "supplied_token": supplied}
    tampered = _tampered_variant(token)
    if tampered:
        cases["tampered_signature"] = _request(url, tampered, timeout)
    unsigned = _unsigned_variant(token)
    cases["alg_none"] = _request(url, unsigned, timeout)

    findings = []
    denied_baseline = baseline["status"] in (401, 403)
    if denied_baseline:
        for case_name in ("tampered_signature", "alg_none"):
            case = cases.get(case_name)
            if case and 200 <= case["status"] < 300:
                findings.append(Finding("API-JWT-INVALID-TOKEN-ACCEPTED", "high",
                    f"Potential {case_name.replace('_',' ')} acceptance",
                    f"The baseline was denied (HTTP {baseline['status']}), but the {case_name} probe returned HTTP {case['status']}. Review response semantics and repeat safely; this is not proof by status alone.",
                    "needs_manual_confirmation"))
    if not findings:
        findings.append(Finding("API-JWT-PROBES-NO-BYPASS-INDICATOR", "info",
            "No invalid-token acceptance indicator observed",
            "No tested invalid-token case returned a 2xx response while the no-token baseline was denied. This limited test cannot prove the endpoint is secure.",
            "indicator"))
    return {"target": url, "method": "GET", "requests_sent": len(cases),
            "cases": cases, "findings": [asdict(x) for x in findings],
            "limitations": "At most four GET requests. No redirects followed. Bodies are fingerprinted then discarded. Only signature tampering and alg=none are probed; no vulnerability is confirmed by status alone."}
