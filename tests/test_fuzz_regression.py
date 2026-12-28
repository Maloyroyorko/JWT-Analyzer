"""Deterministic malformed-input regression corpus (no network access)."""
import random, string, unittest
from jwt_sentinel.core import JWTError, parse_token, b64url_encode

class FuzzRegressionTests(unittest.TestCase):
    def test_random_compact_inputs_never_leak_parser_exceptions(self):
        rng=random.Random(20261228)
        alphabet=string.ascii_letters+string.digits+"-_.="
        for _ in range(1500):
            candidate="".join(rng.choice(alphabet) for _ in range(rng.randrange(0,180)))
            try:
                parse_token(candidate)
            except JWTError:
                pass

    def test_mutated_valid_tokens_are_rejected_or_analyzed_safely(self):
        header=b64url_encode(b'{"alg":"HS256","typ":"JWT"}')
        payload=b64url_encode(b'{"sub":"fuzz","exp":4102444800}')
        token=header+"."+payload+".c2ln"
        rng=random.Random(8725)
        for _ in range(500):
            chars=list(token)
            for __ in range(rng.randrange(1,5)):
                i=rng.randrange(len(chars))
                chars[i]=rng.choice(string.ascii_letters+string.digits+"-_")
            candidate="".join(chars)
            try:
                result=parse_token(candidate)
                self.assertIsInstance(result.header,dict)
                self.assertIsInstance(result.claims,dict)
            except JWTError:
                pass

    def test_oversized_token_rejected_before_json_decode(self):
        with self.assertRaises(JWTError):
            parse_token("A"*1_048_577)

    def test_deeply_nested_json_rejected_cleanly(self):
        segment=b64url_encode((b'{"alg":"HS256"}'))
        deep=b64url_encode((b'{"x":'*1200)+(b'0'+b'}'*1200))
        with self.assertRaises(JWTError):
            parse_token(segment+"."+deep+".c2ln")

if __name__=="__main__":
    unittest.main()
