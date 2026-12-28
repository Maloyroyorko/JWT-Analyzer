"""JWT parsing, cryptographic verification, and defensive claim analysis."""
from __future__ import annotations
import base64, json, time, math
from dataclasses import dataclass, asdict
from typing import Any

class JWTError(ValueError):
    pass

def b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=" for c in value):
        raise JWTError("Invalid base64url segment")
    if len(value) % 4 == 1 or value.count("=") > 2 or ("=" in value and not value.endswith("=" * value.count("="))):
        raise JWTError("Invalid base64url padding")
    raw = value.rstrip("=")
    try:
        decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except Exception as exc:
        raise JWTError("Invalid base64url encoding") from exc
    if b64url_encode(decoded) != raw:
        raise JWTError("Non-canonical base64url encoding")
    return decoded

def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise JWTError(f"Duplicate JSON member: {key}")
        result[key] = value
    return result

def b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

def _reject_constant(value: str):
    raise JWTError(f"Non-standard JSON numeric constant: {value}")

def _json_segment(segment: str, label: str) -> dict[str, Any]:
    try:
        raw = b64url_decode(segment)
        source = raw.decode("utf-8")
        depth = 0
        in_string = False
        escaped = False
        for char in source:
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char in "[{":
                depth += 1
                if depth > 128:
                    raise JWTError(f"{label} exceeds the maximum JSON nesting depth (128)")
            elif char in "]}":
                depth -= 1
        obj = json.loads(source, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise JWTError(f"{label} is not valid JSON or exceeds parser limits") from exc
    if not isinstance(obj, dict):
        raise JWTError(f"{label} must be a JSON object")
    return obj

@dataclass
class Finding:
    code: str
    severity: str
    title: str
    detail: str
    confidence: str = "indicator"

@dataclass
class Analysis:
    header: dict[str, Any]
    claims: dict[str, Any]
    signature_present: bool
    signing_input: str
    signature: bytes
    findings: list[Finding]
    verification: str = "not_attempted"
    verified: bool = False
    def to_dict(self):
        return {"header":self.header,"claims":self.claims,"signature_present":self.signature_present,
                "verification":self.verification,"verified":self.verified,
                "findings":[asdict(x) for x in self.findings]}

def parse_token(token: str) -> Analysis:
    if not isinstance(token, str):
        raise JWTError("JWT input must be text")
    if len(token) > 1_048_576:
        raise JWTError("JWT exceeds the 1 MiB input limit")
    token = token.strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise JWTError("Compact JWT must contain exactly three dot-separated segments")
    header, claims = _json_segment(parts[0], "JOSE header"), _json_segment(parts[1], "JWT claims")
    signature = b64url_decode(parts[2]) if parts[2] else b""
    findings: list[Finding] = []
    alg = header.get("alg")
    if not isinstance(alg, str):
        findings.append(Finding("JWT-ALG-MISSING","high","Missing or invalid alg","The JOSE alg header is absent or is not a string."))
    elif alg.lower() == "none":
        findings.append(Finding("JWT-ALG-NONE","critical","Unsecured JWT algorithm declared","alg=none is present. This is an indicator only; acceptance by an application requires runtime verification."))
    if not signature:
        findings.append(Finding("JWT-SIGNATURE-EMPTY","high","Empty signature","The compact token has an empty signature segment; determine whether the verifier rejects it."))
    for name in ("jku","x5u"):
        if name in header:
            findings.append(Finding("JWT-REMOTE-KEY-URL","medium",f"Remote key URL header: {name}",f"The token supplies {name}. Trust and retrieval policy must be validated; presence alone is not SSRF."))
    if "jwk" in header:
        findings.append(Finding("JWT-EMBEDDED-JWK","medium","Embedded JWK header","The token carries a key. Verify that the application binds trusted keys rather than trusting attacker-supplied material."))
    if "crit" in header:
        crit = header["crit"]
        if not isinstance(crit, list) or not all(isinstance(x, str) for x in crit):
            findings.append(Finding("JWT-CRIT-MALFORMED","high","Malformed crit header","The crit parameter must be an array of header parameter names."))
        elif crit:
            findings.append(Finding("JWT-CRIT-UNSUPPORTED","high","Critical JOSE extensions require handling","The token declares critical extensions; every listed extension must be understood and processed by the verifier."))
    if header.get("b64") is False:
        findings.append(Finding("JWT-DETACHED-PAYLOAD","medium","Unencoded payload mode declared","RFC 7797 b64=false requires explicit critical-header handling and detached payload processing."))
    if "kid" in header and not isinstance(header["kid"], (str,int)):
        findings.append(Finding("JWT-KID-TYPE","low","Unusual kid type","The key identifier is not a string or integer."))
    now = int(time.time())
    for claim in ("exp","nbf","iat"):
        if claim in claims and (isinstance(claims[claim], bool) or not isinstance(claims[claim], (int,float)) or not math.isfinite(claims[claim])):
            findings.append(Finding("JWT-CLAIM-TYPE","medium",f"Invalid {claim} claim type",f"{claim} should be a NumericDate number."))
    if "exp" not in claims:
        findings.append(Finding("JWT-EXP-MISSING","medium","Expiration claim absent","No exp claim is present. Whether this is unsafe depends on the token profile and server policy."))
    elif isinstance(claims["exp"], (int,float)) and claims["exp"] < now:
        findings.append(Finding("JWT-EXPIRED","low","Token is expired","The exp claim is earlier than the current system time."))
    if isinstance(claims.get("nbf"), (int,float)) and not isinstance(claims.get("nbf"),bool) and math.isfinite(claims["nbf"]) and claims["nbf"] > now:
        findings.append(Finding("JWT-NOT-YET-VALID","low","Token is not yet valid","The nbf claim is in the future."))
    if isinstance(claims.get("iat"), (int,float)) and not isinstance(claims.get("iat"),bool) and math.isfinite(claims["iat"]) and claims["iat"] > now:
        findings.append(Finding("JWT-IAT-FUTURE","low","Issued-at claim is in the future","The iat claim is later than the current system time."))
    if "iss" not in claims:
        findings.append(Finding("JWT-ISS-MISSING","low","Issuer claim absent","No iss claim is present; issuer validation may be required by the application profile."))
    if "aud" not in claims:
        findings.append(Finding("JWT-AUD-MISSING","low","Audience claim absent","No aud claim is present; audience validation may be required by the application profile."))
    if alg in ("HS256","HS384","HS512") and not signature:
        pass
    return Analysis(header,claims,bool(signature),parts[0]+"."+parts[1],signature,findings)

def verify_signature(result: Analysis, key: str | bytes) -> bool:
    """Verify using an explicitly supplied key; never infer a key from token data."""
    alg = result.header.get("alg")
    if not isinstance(alg,str) or alg == "none":
        raise JWTError("Refusing to verify missing/none algorithm")
    key_bytes = key.encode() if isinstance(key,str) else key
    data = result.signing_input.encode("ascii")
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, ec, utils, ed25519, ed448, rsa
        from cryptography.hazmat.primitives.hmac import HMAC
        from cryptography.hazmat.primitives import hmac
    except ImportError as exc:
        raise JWTError("Install cryptography to verify signatures: pip install '.[crypto]'") from exc
    if alg.startswith("HS"):
        digest = {"HS256":hashes.SHA256,"HS384":hashes.SHA384,"HS512":hashes.SHA512}.get(alg)
        if not digest: raise JWTError(f"Unsupported algorithm: {alg}")
        minimum = {"HS256":32,"HS384":48,"HS512":64}[alg]
        if len(key_bytes) < minimum:
            result.findings.append(Finding("JWT-HMAC-KEY-WEAK","high","HMAC signing key is shorter than the algorithm hash output",
                f"{alg} requires at least {minimum} bytes of key material; supplied key is {len(key_bytes)} bytes.", "confirmed"))
        mac = hmac.HMAC(key_bytes,digest()); mac.update(data); mac.verify(result.signature)
    elif alg in ("RS256","RS384","RS512","PS256","PS384","PS512","ES256","ES384","ES512","EdDSA"):
        try:
            pub = serialization.load_pem_public_key(key_bytes)
        except ValueError:
            try: pub = serialization.load_pem_private_key(key_bytes,password=None).public_key()
            except Exception as exc: raise JWTError("Key must be a PEM public or private key") from exc
        digest = {"256":hashes.SHA256,"384":hashes.SHA384,"512":hashes.SHA512}
        if alg.startswith("RS"):
            if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < 2048:
                raise JWTError("RS algorithms require an RSA public key of at least 2048 bits")
            h = digest[alg[-3:]](); pub.verify(result.signature,data,padding.PKCS1v15(),h)
        elif alg.startswith("PS"):
            if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < 2048:
                raise JWTError("PS algorithms require an RSA public key of at least 2048 bits")
            h = digest[alg[-3:]](); pub.verify(result.signature,data,padding.PSS(mgf=padding.MGF1(h),salt_length=h.digest_size),h)
        elif alg.startswith("ES"):
            h = digest[alg[-3:]]()
            expected_curve = {"ES256":"secp256r1","ES384":"secp384r1","ES512":"secp521r1"}[alg]
            if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != expected_curve:
                raise JWTError(f"{alg} requires curve {expected_curve}")
            size = (pub.curve.key_size + 7)//8
            if len(result.signature) != size*2: raise JWTError("Invalid raw ECDSA signature length")
            r = int.from_bytes(result.signature[:size],"big"); s = int.from_bytes(result.signature[size:],"big")
            pub.verify(utils.encode_dss_signature(r,s),data,ec.ECDSA(h))
        else:
            if not isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
                raise JWTError("EdDSA requires an Ed25519 or Ed448 public key")
            pub.verify(result.signature,data)
    else:
        raise JWTError(f"Unsupported or disallowed algorithm: {alg}")
    result.verified = True; result.verification = "valid"
    result.findings.append(Finding("JWT-SIGNATURE-VALID","info","Signature verified","The signature is valid for the explicitly supplied key.","confirmed"))
    return True

def verify_with_error(result: Analysis, key: str | bytes) -> bool:
    try:
        verify_signature(result,key); return True
    except Exception as exc:
        result.verified = False; result.verification = f"invalid: {exc}"
        result.findings.append(Finding("JWT-SIGNATURE-INVALID","high","Signature verification failed",str(exc),"confirmed"))
        return False

def inspect_jwks(data: dict[str,Any]) -> list[Finding]:
    if not isinstance(data,dict):
        return [Finding("JWKS-INVALID","high","Invalid JWKS document","Expected a JSON object containing a top-level keys array.")]
    findings=[]; keys=data.get("keys")
    if not isinstance(keys,list): return [Finding("JWKS-INVALID","high","Invalid JWKS document","Expected a top-level keys array.")]
    seen=set()
    for item in keys:
        if not isinstance(item,dict):
            findings.append(Finding("JWKS-KEY-INVALID","medium","Malformed JWKS key","A key entry is not an object.")); continue
        kid=item.get("kid")
        if kid is not None and not isinstance(kid, str):
            findings.append(Finding("JWKS-KID-TYPE","low","Invalid JWKS kid type","A JWK kid should be a string."))
        elif isinstance(kid, str):
            if kid in seen: findings.append(Finding("JWKS-KID-DUPLICATE","medium","Duplicate JWKS kid",f"Duplicate kid value: {kid!r}."))
            seen.add(kid)
        if item.get("use") not in (None,"sig"): findings.append(Finding("JWKS-KEY-USE","low","Non-signature key in JWKS","A key marked for encryption appears in this set."))
        private_members = {"d","p","q","dp","dq","qi","oth"}
        if private_members.intersection(item):
            findings.append(Finding("JWKS-PRIVATE-MATERIAL","critical","Private key material exposed in JWKS","The JWK contains private key parameters and must never be published in a public JWKS endpoint."))
        if item.get("kty")=="oct":
            findings.append(Finding("JWKS-SYMMETRIC-KEY","critical","Symmetric key in JWKS","An octet key contains secret material; never publish it in a public JWKS endpoint."))
        if item.get("kty")=="RSA" and isinstance(item.get("n"),str):
            try:
                bits=int.from_bytes(b64url_decode(item["n"]),"big").bit_length()
                if bits < 2048: findings.append(Finding("JWKS-RSA-WEAK","high","RSA key below 2048 bits",f"RSA modulus is {bits} bits."))
            except JWTError: findings.append(Finding("JWKS-RSA-MALFORMED","medium","Malformed RSA modulus","The RSA modulus is not valid base64url."))
    return findings
