"""Offline JSON document and symmetric key helpers."""
import json
import os
import secrets

KEY_BYTES = {"HS256": 32, "HS384": 48, "HS512": 64}
MAX_DOCUMENT = 1_048_576

def generate_symmetric_key(algorithm):
    if algorithm not in KEY_BYTES:
        raise ValueError("Choose HS256, HS384 or HS512.")
    return secrets.token_bytes(KEY_BYTES[algorithm])

def save_key_file(path, key):
    if not isinstance(key, bytes) or len(key) not in KEY_BYTES.values():
        raise ValueError("Invalid key length.")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as file:
            fd = None
            file.write(key)
    finally:
        if fd is not None:
            os.close(fd)

def parse_json_draft(text):
    if len(text.encode("utf-8")) > MAX_DOCUMENT:
        raise ValueError("JSON document exceeds 1 MiB.")
    def unique(pairs):
        obj = {}
        for name, value in pairs:
            if name in obj:
                raise ValueError("Duplicate JSON member: " + name)
            obj[name] = value
        return obj
    def invalid(value):
        raise ValueError("Non-standard JSON constant: " + value)
    result = json.loads(text, object_pairs_hook=unique, parse_constant=invalid)
    if not isinstance(result, dict):
        raise ValueError("Expected a JSON object.")
    json.dumps(result, allow_nan=False)
    return result

def json_matches(decoded, draft):
    return json.dumps(decoded, sort_keys=True, ensure_ascii=True, allow_nan=False) == json.dumps(draft, sort_keys=True, ensure_ascii=True, allow_nan=False)

def signature_metadata(result):
    alg = result.header.get("alg")
    family = "Unknown or unsupported algorithm"
    expected = None
    if isinstance(alg, str):
        if alg in KEY_BYTES:
            family, expected = "HMAC (symmetric MAC)", KEY_BYTES[alg]
        elif alg in ("RS256", "RS384", "RS512"):
            family = "RSA PKCS#1 v1.5 (asymmetric signature)"
        elif alg in ("PS256", "PS384", "PS512"):
            family = "RSA-PSS (asymmetric signature)"
        elif alg in ("ES256", "ES384", "ES512"):
            family, expected = "ECDSA (asymmetric signature)", {"ES256":64,"ES384":96,"ES512":132}[alg]
        elif alg == "EdDSA":
            family = "EdDSA (asymmetric signature)"
        elif alg == "none":
            family = "Unsecured token"
    return {"format":"JWS compact", "declared_algorithm":alg, "algorithm_family":family,
            "signature_bytes":len(result.signature), "expected_signature_bytes":expected,
            "length_matches":None if expected is None else len(result.signature)==expected,
            "verification":result.verification, "verified":result.verified,
            "encrypted":False, "note":"Header declarations are untrusted. Verification requires a trusted key; signing is not encryption."}

def encryption_metadata(token):
    from .core import _json_segment, b64url_decode, JWTError
    if len(token) > MAX_DOCUMENT:
        raise JWTError("Token exceeds 1 MiB")
    parts = token.strip().split(".")
    if len(parts) != 5:
        raise JWTError("Expected a five-part compact JWE")
    header = _json_segment(parts[0], "JWE header")
    if not isinstance(header.get("alg"), str) or not isinstance(header.get("enc"), str):
        raise JWTError("JWE requires string alg and enc header parameters")
    sizes = [len(b64url_decode(part)) if part else 0 for part in parts[1:]]
    return {"format":"JWE compact", "protected_header":header, "declared_key_management":header["alg"],
            "declared_content_encryption":header["enc"], "encrypted_key_bytes":sizes[0],
            "iv_bytes":sizes[1], "ciphertext_bytes":sizes[2], "authentication_tag_bytes":sizes[3],
            "verified":False, "decrypted":False, "note":"Metadata only. The protected header is unverified and claims are not decrypted."}
