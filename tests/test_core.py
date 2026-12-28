import unittest, json, base64, time
from jwt_sentinel.core import parse_token, JWTError, inspect_jwks

def enc(obj): return base64.urlsafe_b64encode(json.dumps(obj,separators=(",",":")).encode()).rstrip(b"=").decode()
class CoreTests(unittest.TestCase):
    def test_parse_and_expired_claim(self):
        token=enc({"alg":"HS256","typ":"JWT"})+"."+enc({"exp":1})+".c2ln"
        r=parse_token(token); self.assertEqual(r.header["alg"],"HS256"); self.assertTrue(any(x.code=="JWT-EXPIRED" for x in r.findings))
    def test_none_algorithm_indicator(self):
        token=enc({"alg":"none"})+"."+enc({"sub":"demo"})+"."
        r=parse_token(token); self.assertTrue(any(x.code=="JWT-ALG-NONE" for x in r.findings))
    def test_reject_bad_parts(self):
        with self.assertRaises(JWTError): parse_token("a.b")
    def test_non_object_jwks_input(self):
        self.assertEqual(inspect_jwks([])[0].code,"JWKS-INVALID")
    def test_jwks_duplicate_kid(self):
        f=inspect_jwks({"keys":[{"kid":"x","kty":"EC"},{"kid":"x","kty":"EC"}]})
        self.assertTrue(any(x.code=="JWKS-KID-DUPLICATE" for x in f))
if __name__=="__main__": unittest.main()
