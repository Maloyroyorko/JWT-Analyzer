"""Local JWK/JWKS key selection and JWT signature verification."""
from __future__ import annotations
from typing import Any
from .core import Analysis, Finding, JWTError, b64url_decode, verify_signature

def _pem(public_key) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

def _public_key(jwk: dict[str, Any]):
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
    except ImportError as exc:
        raise JWTError("Install cryptography to load JWK keys: pip install '.[crypto]'") from exc
    kty = jwk.get("kty")
    if kty == "RSA":
        n, e = int.from_bytes(b64url_decode(jwk["n"]), "big"), int.from_bytes(b64url_decode(jwk["e"]), "big")
        if n.bit_length() < 2048 or e < 3 or e % 2 == 0:
            raise JWTError("JWKS RSA key must have a modulus of at least 2048 bits and a valid exponent")
        return _pem(rsa.RSAPublicNumbers(e, n).public_key())
    if kty == "EC":
        curves = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "P-521": ec.SECP521R1}
        curve = curves.get(jwk.get("crv"))
        if not curve:
            raise JWTError("Unsupported EC JWK curve")
        x, y = int.from_bytes(b64url_decode(jwk["x"]), "big"), int.from_bytes(b64url_decode(jwk["y"]), "big")
        return _pem(ec.EllipticCurvePublicNumbers(x, y, curve()).public_key())
    if kty == "OKP":
        raw = b64url_decode(jwk["x"])
        if jwk.get("crv") == "Ed25519":
            return _pem(ed25519.Ed25519PublicKey.from_public_bytes(raw))
        if jwk.get("crv") == "Ed448":
            return _pem(ed448.Ed448PublicKey.from_public_bytes(raw))
        raise JWTError("Unsupported OKP JWK curve")
    if kty == "oct":
        if not isinstance(jwk.get("k"), str):
            raise JWTError("Symmetric JWK is missing key material")
        return b64url_decode(jwk["k"])
    raise JWTError(f"Unsupported JWK key type: {kty!r}")

def verify_with_jwks(result: Analysis, document: dict[str, Any]) -> str:
    if not isinstance(document,dict):
        raise JWTError("JWKS document must be a JSON object")
    keys = document.get("keys")
    if not isinstance(keys, list):
        raise JWTError("JWKS must contain a keys array")
    kid = result.header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise JWTError("Token must contain a non-empty kid for deterministic JWKS key selection")
    matches = [item for item in keys if isinstance(item, dict) and item.get("kid") == kid]
    if len(matches) != 1:
        raise JWTError(f"Expected exactly one JWKS key for kid {kid!r}; found {len(matches)}")
    item = matches[0]
    verify_with_jwk(result, item)
    result.findings.append(Finding("JWT-JWKS-KEY-MATCH","info","Signature verified with selected JWKS key",
        f"The JWT signature verified using the unique local JWKS key with kid {kid!r}.", "confirmed"))
    return kid

def verify_with_jwk(result: Analysis, item: dict[str, Any]) -> None:
    """Verify with one explicitly selected local trusted JWK."""
    if not isinstance(item, dict):
        raise JWTError("JWK must be a JSON object")
    if item.get("kid") is not None and result.header.get("kid") is not None and item["kid"] != result.header["kid"]:
        raise JWTError("Explicit JWK kid does not match JWT kid")
    if item.get("use") not in (None, "sig"):
        raise JWTError("Selected JWK is not marked for signature use")
    key_ops = item.get("key_ops")
    if key_ops is not None and (not isinstance(key_ops, list) or "verify" not in key_ops):
        raise JWTError("Selected JWK does not permit verification")
    if item.get("alg") is not None and item.get("alg") != result.header.get("alg"):
        raise JWTError("JWK alg does not match the JWT alg")
    try:
        key = _public_key(item)
    except JWTError:
        raise
    except (KeyError, ValueError, TypeError, OverflowError) as exc:
        raise JWTError(f"Malformed selected JWK: {exc}") from exc
    if item.get("kty") == "oct" and result.header.get("alg") not in ("HS256", "HS384", "HS512"):
        raise JWTError("Symmetric JWK cannot verify an asymmetric JWT algorithm")
    if not isinstance(result.header.get("alg"), str):
        raise JWTError("JWT algorithm must be a string")
    if item.get("kty") != "oct" and result.header["alg"].startswith("HS"):
        raise JWTError("Asymmetric JWK cannot verify an HMAC JWT algorithm")
    try:
        verify_signature(result, key)
    except Exception as exc:
        raise JWTError(f"Signature verification failed: {exc}") from exc
