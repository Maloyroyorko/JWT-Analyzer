"""Caller-supplied JWT claim policy checks."""
from __future__ import annotations
import time
from .core import Analysis, Finding, JWTError

def audit_claim_policy(result: Analysis, expected_issuer: str | None = None,
                       expected_audience: str | None = None, leeway: int = 0) -> list[Finding]:
    if leeway < 0 or leeway > 3600:
        raise JWTError("Clock leeway must be between 0 and 3600 seconds")
    now = int(time.time())
    claims = result.claims
    findings = []
    exp, nbf = claims.get("exp"), claims.get("nbf")
    if isinstance(exp, (int,float)) and not isinstance(exp,bool) and exp < now-leeway:
        findings.append(Finding("JWT-POLICY-EXPIRED","high","Token fails expiration policy","The token is expired beyond configured clock leeway.","confirmed"))
    if isinstance(nbf, (int,float)) and not isinstance(nbf,bool) and nbf > now+leeway:
        findings.append(Finding("JWT-POLICY-NBF","high","Token fails not-before policy","The token is not yet valid beyond configured clock leeway.","confirmed"))
    if expected_issuer is not None and claims.get("iss") != expected_issuer:
        findings.append(Finding("JWT-ISS-MISMATCH","high","Issuer mismatch","The token issuer does not match the caller-supplied expected issuer.","confirmed"))
    if expected_audience is not None:
        aud=claims.get("aud"); audiences=aud if isinstance(aud,list) else [aud]
        if expected_audience not in audiences:
            findings.append(Finding("JWT-AUD-MISMATCH","high","Audience mismatch","The token audience does not include the caller-supplied expected audience.","confirmed"))
    return findings
