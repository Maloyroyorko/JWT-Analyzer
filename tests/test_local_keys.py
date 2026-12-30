import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jwt_sentinel.core import parse_token, verify_with_error
from jwt_sentinel.local_keys import ALGORITHMS, generate_key, demo_token, export_text, storage_folder, set_storage_folder


class LocalKeyTests(unittest.TestCase):
    def test_all_algorithms(self):
        for alg in ALGORITHMS:
            with self.subTest(algorithm=alg):
                key = generate_key(alg)
                token = demo_token(key)
                result = parse_token(token)
                verify_with_error(result, key.verification_key())
                self.assertTrue(result.verified)
                self.assertEqual(result.header["kid"], key.kid)
                self.assertEqual(result.claims["aud"], "urn:jwt-sentinel:demo")
                self.assertEqual(result.claims["exp"]-result.claims["iat"], 900)
                self.assertEqual(key.jwk(True)["alg"], alg)
                if key.kind != "oct":
                    self.assertNotIn("d", key.jwk())
                    self.assertIn("PUBLIC KEY", key.pem())
                    self.assertIn("PRIVATE KEY", key.pem(True))
                else:
                    with self.assertRaises(ValueError):
                        key.jwk()

    def test_storage_and_exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            config=root/"config"/"preferences.json"
            with patch("jwt_sentinel.local_keys.config_path", return_value=config):
                self.assertIsNone(storage_folder())
                self.assertEqual(set_storage_folder(root), root.resolve())
                self.assertEqual(storage_folder(), root.resolve())
                one=export_text(root,"token","synthetic")
                two=export_text(root,"token","synthetic")
                self.assertNotEqual(one,two)
                self.assertEqual(one.parent,root)
                self.assertEqual(one.suffix,".txt")
                self.assertEqual(one.read_text(),"synthetic\n")
                with self.assertRaises(ValueError):
                    export_text(root,"../bad","x")


if __name__=="__main__":
    unittest.main()
