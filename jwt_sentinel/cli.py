from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from .core import parse_token, verify_with_error, inspect_jwks, JWTError

def main(argv=None):
    p=argparse.ArgumentParser(prog="jwt-sentinel",description="JWT Sentinel — defensive JWT security analyzer")
    p.add_argument("token",nargs="?",help="Compact JWT (avoid shell history for sensitive tokens)")
    p.add_argument("--file",help="Read a token from a file")
    p.add_argument("--key-file",help="PEM or HMAC key file for signature verification")
    p.add_argument("--jwks",help="Analyze a local JWKS JSON file")
    p.add_argument("--json",dest="json_out",help="Write machine-readable report to this path")
    p.add_argument("--show-token",action="store_true",help="Include decoded token data in output")
    a=p.parse_args(argv)
    try:
        if a.jwks:
            data=json.loads(Path(a.jwks).read_text(encoding="utf-8")); findings=inspect_jwks(data)
            report={"type":"jwks","findings":[vars(x) for x in findings]}
        else:
            token=Path(a.file).read_text(encoding="utf-8").strip() if a.file else a.token
            if not token:
                token=sys.stdin.read().strip()
            result=parse_token(token)
            if a.key_file: verify_with_error(result,Path(a.key_file).read_bytes())
            report=result.to_dict()
            if a.show_token: report["signing_input"]=result.signing_input
        print(json.dumps(report,indent=2,ensure_ascii=False))
        if a.json_out: Path(a.json_out).write_text(json.dumps(report,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
        return 0
    except (JWTError,OSError,json.JSONDecodeError) as exc:
        print(f"error: {exc}",file=sys.stderr); return 2

if __name__=="__main__": raise SystemExit(main())
