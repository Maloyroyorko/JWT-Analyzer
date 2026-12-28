"""Finding correlation and operator-controlled severity presentation."""
from __future__ import annotations
from collections import Counter
from copy import deepcopy
from .core import JWTError
SEVERITIES={"info","low","medium","high","critical"}
_GROUPS={
 "token_integrity":("JWT-ALG-","JWT-SIGNATURE-","JWT-CRIT-","JWT-DETACHED"),
 "key_management":("JWKS-","JWT-JWKS-","JWT-HMAC-KEY-","JWT-REMOTE-KEY-","JWT-EMBEDDED-JWK"),
 "claims_policy":("JWT-EXP-","JWT-NBF-","JWT-IAT-","JWT-ISS-","JWT-AUD-","JWT-CLAIM-","JWT-POLICY-"),
 "endpoint_verification":("API-JWT-","API-AUTH-"),
}
def correlate_report(report: dict, overrides: dict | None = None) -> dict:
    overrides=overrides or {}
    if not isinstance(overrides,dict): raise JWTError("Severity overrides must be a JSON object")
    for code,severity in overrides.items():
        if not isinstance(code,str) or not isinstance(severity,str) or severity not in SEVERITIES:
            raise JWTError(f"Invalid severity override for {code!r}; allowed: {sorted(SEVERITIES)}")
    result=deepcopy(report); found=[]
    def walk(value):
        if isinstance(value,dict):
            items=value.get("findings")
            if isinstance(items,list):
                for item in items:
                    if isinstance(item,dict) and {"code","severity","title"}.issubset(item):
                        if item["code"] in overrides:
                            item["original_severity"]=item["severity"]; item["severity"]=overrides[item["code"]]
                        found.append(item)
            for key,child in value.items():
                if key!="findings": walk(child)
        elif isinstance(value,list):
            for child in value: walk(child)
    walk(result); groups={}
    for name,prefixes in _GROUPS.items():
        members=[x for x in found if any(str(x.get("code","")).startswith(p) for p in prefixes)]
        if members: groups[name]={"count":len(members),"codes":sorted({x["code"] for x in members})}
    result["finding_summary"]={"total":len(found),"severity_counts":dict(Counter(x.get("severity","unknown") for x in found)),
      "correlated_groups":groups,"severity_overrides_applied":len(overrides),
      "note":"Severity overrides affect report presentation only; they do not change detection confidence or verification."}
    return result
