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

    def test_rs256_jwks_signature(self):
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        from cryptography.hazmat.primitives import hashes
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        pub=key.public_key().public_numbers()
        head=enc({"alg":"RS256","kid":"rsa-key"}); body=enc({"sub":"rsa-test"})
        signing=(head+"."+body).encode()
        sig=key.sign(signing,padding.PKCS1v15(),hashes.SHA256())
        token=head+"."+body+"."+enc_bytes(sig)
        jwks={"keys":[{"kty":"RSA","kid":"rsa-key","alg":"RS256","use":"sig","key_ops":["verify"],
            "n":enc_bytes(pub.n.to_bytes((pub.n.bit_length()+7)//8,"big")),
            "e":enc_bytes(pub.e.to_bytes((pub.e.bit_length()+7)//8,"big"))}]}
        self.assertEqual(verify_with_jwks(parse_token(token),jwks),"rsa-key")
    def test_es256_jwks_signature(self):
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        from cryptography.hazmat.primitives import hashes
        key=ec.generate_private_key(ec.SECP256R1())
        pub=key.public_key().public_numbers()
        head=enc({"alg":"ES256","kid":"ec-key"}); body=enc({"sub":"ec-test"})
        signing=(head+"."+body).encode()
        der=key.sign(signing,ec.ECDSA(hashes.SHA256()))
        rr,ss=utils.decode_dss_signature(der)
        sig=rr.to_bytes(32,"big")+ss.to_bytes(32,"big")
        token=head+"."+body+"."+enc_bytes(sig)
        jwks={"keys":[{"kty":"EC","kid":"ec-key","alg":"ES256","use":"sig","key_ops":["verify"],
            "crv":"P-256","x":enc_bytes(pub.x.to_bytes(32,"big")),"y":enc_bytes(pub.y.to_bytes(32,"big"))}]}
        self.assertEqual(verify_with_jwks(parse_token(token),jwks),"ec-key")


    def test_authorized_probe_flags_alg_none_acceptance(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from threading import Thread
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                auth=self.headers.get("Authorization","")
                if auth.startswith("Bearer ") and auth.endswith("."):
                    self.send_response(200); body=b"protected"
                elif auth.startswith("Bearer "):
                    self.send_response(200); body=b"protected"
                else:
                    self.send_response(401); body=b"denied"
                self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
            def log_message(self,*args): pass
        server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        thread=Thread(target=server.serve_forever,daemon=True); thread.start()
        try:
            token=signed_hs256({"sub":"probe"},b"secret","k")
            result=compare_endpoint(f"http://127.0.0.1:{server.server_port}/private",token)
            self.assertEqual(result["requests_sent"],4)
            self.assertTrue(any(x["code"]=="API-JWT-INVALID-TOKEN-ACCEPTED" for x in result["findings"]))
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_short_hmac_key_is_reported(self):
        token=signed_hs256({"sub":"weak-key"},b"tiny")
        result=parse_token(token)
        self.assertTrue(verify_signature(result,b"tiny"))
        self.assertTrue(any(f.code=="JWT-HMAC-KEY-WEAK" for f in result.findings))
    def test_jwks_bad_signature_is_reported_as_jwt_error(self):
        token=signed_hs256({"sub":"demo"},b"correct-key","key-1")
        doc={"keys":[{"kty":"oct","kid":"key-1","alg":"HS256","use":"sig","key_ops":["verify"],"k":enc_bytes(b"wrong-key")}]}
        with self.assertRaises(JWTError): verify_with_jwks(parse_token(token),doc)
if __name__=="__main__": unittest.main()
