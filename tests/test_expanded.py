import unittest, json, base64, time, hmac, hashlib
from jwt_sentinel.core import parse_token, JWTError, inspect_jwks, verify_signature
from jwt_sentinel.policy import audit_claim_policy
from jwt_sentinel.active import compare_endpoint
from jwt_sentinel.jwk import verify_with_jwks

def enc(obj): return base64.urlsafe_b64encode(json.dumps(obj,separators=(",",":")).encode()).rstrip(b"=").decode()
def enc_bytes(value): return base64.urlsafe_b64encode(value).rstrip(b"=").decode()
def signed_hs256(claims, key, kid=None):
    header={"alg":"HS256","typ":"JWT"}
    if kid: header["kid"]=kid
    head=enc(header); body=enc(claims); msg=(head+"."+body).encode()
    return head+"."+body+"."+enc_bytes(hmac.new(key,msg,hashlib.sha256).digest())

class ExpandedTests(unittest.TestCase):
    def test_duplicate_json_keys_rejected(self):
        raw=enc_bytes(b'{"alg":"HS256","alg":"none"}')
        with self.assertRaises(JWTError): parse_token(raw+"."+enc({"sub":"x"})+".c2ln")
    def test_critical_header_flagged(self):
        r=parse_token(enc({"alg":"HS256","crit":["exp"]})+"."+enc({"exp":int(time.time())+60})+".c2ln")
        self.assertTrue(any(f.code=="JWT-CRIT-UNSUPPORTED" for f in r.findings))
    def test_bool_numeric_date_rejected(self):
        r=parse_token(enc({"alg":"HS256"})+"."+enc({"exp":True})+".c2ln")
        self.assertTrue(any(f.code=="JWT-CLAIM-TYPE" for f in r.findings))
    def test_claim_policy_mismatch(self):
        r=parse_token(enc({"alg":"HS256"})+"."+enc({"iss":"issuer-a","aud":"api-a","exp":int(time.time())+60})+".c2ln")
        f=audit_claim_policy(r,"issuer-b","api-b")
        self.assertEqual({x.code for x in f},{"JWT-ISS-MISMATCH","JWT-AUD-MISMATCH"})
    def test_jwks_non_array(self):
        self.assertEqual(inspect_jwks({})[0].code,"JWKS-INVALID")
    def test_jwks_missing_kids_not_duplicate(self):
        self.assertFalse(any(x.code=="JWKS-KID-DUPLICATE" for x in inspect_jwks({"keys":[{"kty":"EC"},{"kty":"RSA"}]})))
    def test_jwks_unhashable_kid_is_reported(self):
        self.assertTrue(any(x.code=="JWKS-KID-TYPE" for x in inspect_jwks({"keys":[{"kid":[],"kty":"EC"}]})))
    def test_jwks_private_material_detected(self):
        self.assertTrue(any(x.code=="JWKS-PRIVATE-MATERIAL" for x in inspect_jwks({"keys":[{"kty":"RSA","d":"secret"}]})))
    def test_probe_rejects_file_scheme(self):
        with self.assertRaises(JWTError): compare_endpoint("file:///etc/passwd","abc")
    def test_probe_rejects_plain_http_external(self):
        with self.assertRaises(JWTError): compare_endpoint("http://example.com/api","abc")
    def test_hmac_signature_valid(self):
        key=b"unit-test-secret"; token=signed_hs256({"sub":"demo","exp":int(time.time())+60},key)
        self.assertTrue(verify_signature(parse_token(token),key))
    def test_hmac_signature_rejects_wrong_key(self):
        token=signed_hs256({"sub":"demo"},b"right-secret")
        with self.assertRaises(Exception): verify_signature(parse_token(token),b"wrong-secret")
    def test_jwks_hmac_signature_valid(self):
        key=b"unit-test-secret"; token=signed_hs256({"sub":"demo"},key,"key-1")
        doc={"keys":[{"kty":"oct","kid":"key-1","alg":"HS256","use":"sig","key_ops":["verify"],"k":enc_bytes(key)}]}
        result=parse_token(token)
        self.assertEqual(verify_with_jwks(result,doc),"key-1")
        self.assertTrue(result.verified)
    def test_jwks_requires_kid(self):
        token=signed_hs256({"sub":"demo"},b"secret")
        with self.assertRaises(JWTError): verify_with_jwks(parse_token(token),{"keys":[]})
if __name__=="__main__": unittest.main()
