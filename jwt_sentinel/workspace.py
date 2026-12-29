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
