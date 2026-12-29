import tempfile
import unittest
from pathlib import Path
from jwt_sentinel.workspace import generate_symmetric_key, save_key_file, parse_json_draft, json_matches, signature_metadata, encryption_metadata
from jwt_sentinel.core import parse_token, b64url_encode, JWTError

class WorkspaceTests(unittest.TestCase):
    def test_key_lengths_and_randomness(self):
        for algorithm, size in (("HS256", 32), ("HS384", 48), ("HS512", 64)):
            first = generate_symmetric_key(algorithm)
            self.assertEqual(len(first), size)
            self.assertNotEqual(first, generate_symmetric_key(algorithm))
        with self.assertRaises(ValueError):
            generate_symmetric_key("unknown")

    def test_save_key_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "local.key"
            key = generate_symmetric_key("HS256")
            save_key_file(path, key)
            self.assertEqual(path.read_bytes(), key)
            with self.assertRaises(FileExistsError):
                save_key_file(path, generate_symmetric_key("HS256"))
            self.assertEqual(path.read_bytes(), key)

    def test_json_editor_accepts_objects_only(self):
        self.assertEqual(parse_json_draft('{"label":"local"}'), {"label":"local"})
        for draft in ('[]','{"x":NaN}','{"a":1,"a":2}','{"x":1e999}', "x" * 1048577):
            with self.assertRaises(ValueError):
                parse_json_draft(draft)

    def test_json_comparison_is_type_sensitive(self):
        self.assertTrue(json_matches({"a":1,"b":"x"}, {"b":"x","a":1}))
        self.assertFalse(json_matches({"a":True}, {"a":1}))

    def test_signature_metadata(self):
        for alg, length, family in (("HS256", 32, "HMAC"), ("RS256", 256, "RSA"), ("ES256", 64, "ECDSA")):
            import json
            token = ".".join((b64url_encode(json.dumps({"alg":alg}).encode()), b64url_encode(b'{"sub":"local"}'), b64url_encode(b"x"*length)))
            result = signature_metadata(parse_token(token))
            self.assertIn(family, result["algorithm_family"])
            self.assertEqual(result["signature_bytes"], length)
            self.assertFalse(result["verified"])

    def test_jwe_metadata_is_unverified(self):
        header=b64url_encode(b'{"alg":"dir","enc":"A256GCM"}')
        token=".".join((header,"",b64url_encode(b"x"*12),b64url_encode(b"x"*17),b64url_encode(b"x"*16)))
        result=encryption_metadata(token)
        self.assertEqual(result["ciphertext_bytes"],17)
        self.assertEqual(result["declared_content_encryption"],"A256GCM")
        self.assertFalse(result["verified"])
        self.assertFalse(result["decrypted"])
        with self.assertRaises(JWTError):
            encryption_metadata("x.y.z")

    def test_explicit_local_jwk_verification(self):
        import hashlib, hmac, json
        from jwt_sentinel.jwk import verify_with_jwk
        key=generate_symmetric_key("HS256")
        signing_input=".".join((b64url_encode(b'{"alg":"HS256"}'), b64url_encode(b'{"sub":"synthetic"}')))
        signature=hmac.new(key, signing_input.encode(), hashlib.sha256).digest()
        token=signing_input+"."+b64url_encode(signature)
        result=parse_token(token)
        verify_with_jwk(result, {"kty":"oct","k":b64url_encode(key),"alg":"HS256","use":"sig"})
        self.assertTrue(result.verified)
        with self.assertRaises(JWTError):
            verify_with_jwk(parse_token(token), {"kty":"oct","k":b64url_encode(key),"alg":"HS384"})
