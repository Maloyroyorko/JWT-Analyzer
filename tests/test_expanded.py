import unittest, json, base64, time
from jwt_sentinel.core import parse_token, JWTError, inspect_jwks
from jwt_sentinel.policy import audit_claim_policy
from jwt_sentinel.active import compare_endpoint

def enc(obj): return base64.urlsafe_b64encode(json.dumps(obj,separators=(",",":")).encode()).rstrip(b"=").decode()
class ExpandedTests(unittest.TestCase):
    def test_duplicate_json_keys_rejected(self):
        raw = base64.urlsafe_b64encode(b'{"alg":"HS256","alg":"none"}').rstrip(b"=").decode()
        with self.assertRaises(JWTError): parse_token(raw+"."+enc({"sub":"x"})+".c2ln")
    def test_critical_header_flagged(self):
        r = parse_token(enc({"alg":"HS256","crit":["exp"]})+"."+enc({"exp":int(time.time())+60})+".c2ln")
        self.assertTrue(any(f.code=="JWT-CRIT-UNSUPPORTED" for f in r.findings))
    def test_bool_numeric_date_rejected(self):
        r = parse_token(enc({"alg":"HS256"})+"."+enc({"exp":True})+".c2ln")
        self.assertTrue(any(f.code=="JWT-CLAIM-TYPE" for f in r.findings))
    def test_claim_policy_mismatch(self):
        r = parse_token(enc({"alg":"HS256"})+"."+enc({"iss":"issuer-a","aud":"api-a","exp":int(time.time())+60})+".c2ln")
        f = audit_claim_policy(r,"issuer-b","api-b")
        self.assertEqual({x.code for x in f},{"JWT-ISS-MISMATCH","JWT-AUD-MISMATCH"})
    def test_jwks_non_array(self):
        self.assertEqual(inspect_jwks({})[0].code,"JWKS-INVALID")
    def test_probe_requires_explicit_url(self):
        with self.assertRaises(JWTError): compare_endpoint("file:///etc/passwd","abc")
if __name__=="__main__": unittest.main()
