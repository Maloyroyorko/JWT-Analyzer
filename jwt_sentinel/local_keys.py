"""Local test key inventory, export and demonstration tokens."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from .core import b64url_encode
from .workspace import generate_symmetric_key, KEY_BYTES

ALGORITHMS = (*KEY_BYTES, "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
              "ES256", "ES384", "ES512", "EdDSA")


def _number(value, width=None):
    return b64url_encode(value.to_bytes(width or max(1, (value.bit_length() + 7) // 8), "big"))


@dataclass
class LocalKey:
    kid: str
    alg: str
    kind: str
    size: str
    material: object

    def jwk(self, private=False):
        from cryptography.hazmat.primitives import serialization
        data = {"kid": self.kid, "alg": self.alg, "use": "sig"}
        if self.kind == "oct":
            if not private:
                raise ValueError("Symmetric keys have no public representation.")
            return {**data, "kty": "oct", "k": b64url_encode(self.material)}
        public = self.material.public_key()
        if self.kind == "RSA":
            n = public.public_numbers()
            data.update(kty="RSA", n=_number(n.n), e=_number(n.e))
            if private:
                p = self.material.private_numbers()
                data.update(d=_number(p.d), p=_number(p.p), q=_number(p.q),
                            dp=_number(p.dmp1), dq=_number(p.dmq1), qi=_number(p.iqmp))
        elif self.kind == "EC":
            n = public.public_numbers()
            curve, width = {"ES256": ("P-256", 32), "ES384": ("P-384", 48),
                            "ES512": ("P-521", 66)}[self.alg]
            data.update(kty="EC", crv=curve, x=_number(n.x, width), y=_number(n.y, width))
            if private:
                data["d"] = _number(self.material.private_numbers().private_value, width)
        else:
            data.update(kty="OKP", crv="Ed25519", x=b64url_encode(public.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)))
            if private:
                data["d"] = b64url_encode(self.material.private_bytes(
                    serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                    serialization.NoEncryption()))
        return data

    def pem(self, private=False):
        from cryptography.hazmat.primitives import serialization
        if self.kind == "oct":
            raise ValueError("Use JWK for symmetric keys.")
        if private:
            raw = self.material.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        else:
            raw = self.material.public_key().public_bytes(serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo)
        return raw.decode("ascii")

    def verification_key(self):
        return self.material if self.kind == "oct" else self.pem().encode("ascii")


def generate_key(algorithm, rsa_bits=2048):
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519
    if algorithm not in ALGORITHMS:
        raise ValueError("Unsupported signature algorithm.")
    kid = str(uuid.uuid4())
    if algorithm in KEY_BYTES:
        return LocalKey(kid, algorithm, "oct", str(KEY_BYTES[algorithm] * 8),
                        generate_symmetric_key(algorithm))
    if algorithm.startswith(("RS", "PS")):
        if rsa_bits not in (2048, 3072, 4096):
            raise ValueError("Choose 2048, 3072 or 4096 RSA bits.")
        return LocalKey(kid, algorithm, "RSA", str(rsa_bits),
                        rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits))
    if algorithm.startswith("ES"):
        curve = {"ES256": ec.SECP256R1(), "ES384": ec.SECP384R1(),
                 "ES512": ec.SECP521R1()}[algorithm]
        return LocalKey(kid, algorithm, "EC", str(curve.key_size),
                        ec.generate_private_key(curve))
    return LocalKey(kid, algorithm, "OKP", "Ed25519", ed25519.Ed25519PrivateKey.generate())


def demo_token(key):
    """Create a short-lived synthetic token for a local verification exercise."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, utils
    now = int(time.time())
    header = {"typ": "JWT", "alg": key.alg, "kid": key.kid}
    claims = {"iss": "https://jwt-sentinel.example.test", "aud": "urn:jwt-sentinel:demo",
              "sub": "local-demo", "iat": now, "nbf": now, "exp": now + 900,
              "jti": str(uuid.uuid4())}
    encode = lambda item: b64url_encode(json.dumps(item, separators=(",", ":")).encode("utf-8"))
    data = (encode(header) + "." + encode(claims)).encode("ascii")
    alg = key.alg
    if key.kind == "oct":
        signature = hmac.new(key.material, data, getattr(hashlib, "sha" + alg[2:])).digest()
    elif key.kind == "OKP":
        signature = key.material.sign(data)
    else:
        digest = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}[alg[2:]]()
        if key.kind == "RSA":
            pad = padding.PKCS1v15() if alg.startswith("RS") else padding.PSS(
                mgf=padding.MGF1(digest), salt_length=digest.digest_size)
            signature = key.material.sign(data, pad, digest)
        else:
            r, s = utils.decode_dss_signature(key.material.sign(data, ec.ECDSA(digest)))
            width = (key.material.curve.key_size + 7) // 8
            signature = r.to_bytes(width, "big") + s.to_bytes(width, "big")
    return data.decode("ascii") + "." + b64url_encode(signature)


def config_path():
    base = Path(os.environ.get("LOCALAPPDATA", Path.home() / ".config"))
    return base / "JWT Sentinel" / "preferences.json"


def storage_folder():
    try:
        value = json.loads(config_path().read_text(encoding="utf-8-sig"))
        folder = Path(value["export_folder"])
        return folder if folder.is_absolute() and folder.is_dir() else None
    except (OSError, ValueError, TypeError, KeyError):
        return None


def set_storage_folder(folder):
    folder = Path(folder).resolve(strict=True)
    if not folder.is_dir():
        raise ValueError("Select an existing folder.")
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name("preferences-" + uuid.uuid4().hex + ".tmp")
    try:
        with temp.open("x", encoding="utf-8") as f:
            json.dump({"export_folder": str(folder)}, f)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)
    return folder


def export_text(folder, prefix, value):
    if prefix not in ("key", "token"):
        raise ValueError("Unsupported export type.")
    path = Path(folder) / (prefix + "-" + uuid.uuid4().hex + ".txt")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(value + "\n")
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path
