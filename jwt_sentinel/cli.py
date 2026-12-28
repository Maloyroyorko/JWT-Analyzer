from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from .core import parse_token, verify_with_error, inspect_jwks, JWTError
from .policy import audit_claim_policy
from .report import write_html
from .correlation import correlate_report
from . import __version__

def main(argv=None):
    p=argparse.ArgumentParser(prog="jwt-sentinel",description="JWT Sentinel — defensive JWT security analyzer")
    p.add_argument("--version",action="version",version=f"%(prog)s {__version__}")
    p.add_argument("token",nargs="?",help="Compact JWT (avoid shell history for sensitive tokens)")
    p.add_argument("--file",help="Read a token from a file")
    p.add_argument("--key-file",help="PEM or HMAC key file for signature verification")
    p.add_argument("--jwks",help="Analyze a local JWKS JSON file")
    p.add_argument("--json",dest="json_out",help="Write machine-readable report to this path")
    p.add_argument("--html",dest="html_out",help="Write an HTML security report")
    p.add_argument("--issuer",help="Expected issuer for explicit claim-policy validation")
    p.add_argument("--audience",help="Expected audience for explicit claim-policy validation")
    p.add_argument("--leeway",type=int,default=0,help="Claim clock leeway in seconds (0–3600)")
    p.add_argument("--probe-url",help="Send baseline and bearer GET requests to this exact authorized endpoint")
    p.add_argument("--confirm-authorized",action="store_true",help="Required acknowledgement before sending a JWT to --probe-url")
    p.add_argument("--timeout",type=float,default=8.0,help="Probe timeout (1–15 seconds)")
    p.add_argument("--severity-config",help="JSON file mapping finding codes to presentation severities")
    p.add_argument("--show-token",action="store_true",help="Include decoded token data in output")
    a=p.parse_args(argv)
    try:
        if a.jwks and not a.file and not a.token:
            data=json.loads(Path(a.jwks).read_text(encoding="utf-8"))
            findings=inspect_jwks(data)
            report={"type":"jwks","findings":[vars(x) for x in findings]}
        else:
            token=Path(a.file).read_text(encoding="utf-8").strip() if a.file else a.token
            if not token: token=sys.stdin.read().strip()
            result=parse_token(token)
            if a.key_file: verify_with_error(result,Path(a.key_file).read_bytes())
            if a.jwks:
                from .jwk import verify_with_jwks
                jwks_data=json.loads(Path(a.jwks).read_text(encoding="utf-8"))
                verify_with_jwks(result,jwks_data)
            result.findings.extend(audit_claim_policy(result,a.issuer,a.audience,a.leeway))
            report=result.to_dict()
            if a.show_token: report["signing_input"]=result.signing_input
            if a.probe_url:
                if not a.confirm_authorized:
                    raise JWTError("Refusing network probe: supply --confirm-authorized only for an endpoint you own or are authorized to test")
                from .active import compare_endpoint
                report["authorized_endpoint_comparison"]=compare_endpoint(a.probe_url,token,a.timeout)
        overrides={}
        if a.severity_config:
            overrides=json.loads(Path(a.severity_config).read_text(encoding="utf-8"))
            if not isinstance(overrides,dict): raise JWTError("Severity config must be a JSON object")
        report=correlate_report(report,overrides)
        rendered=json.dumps(report,indent=2,ensure_ascii=False)
        print(rendered)
        if a.json_out: Path(a.json_out).write_text(rendered+"\n",encoding="utf-8")
        if a.html_out: write_html(report,a.html_out)
        return 0
    except (JWTError,OSError,json.JSONDecodeError) as exc:
        print(f"error: {exc}",file=sys.stderr); return 2

if __name__=="__main__": raise SystemExit(main())
