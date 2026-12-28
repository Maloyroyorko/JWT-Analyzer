import unittest, json
from jwt_sentinel.core import parse_token, JWTError, b64url_encode
from jwt_sentinel.correlation import correlate_report
def enc(obj): return b64url_encode(json.dumps(obj,separators=(",",":")).encode())
class CorrelationTests(unittest.TestCase):
 def test_correlates_and_counts(self):
  out=correlate_report({"findings":[{"code":"JWT-ALG-NONE","severity":"critical","title":"none","detail":"x"}]})
  self.assertEqual(out["finding_summary"]["total"],1)
  self.assertIn("token_integrity",out["finding_summary"]["correlated_groups"])
 def test_override_is_presentation_only(self):
  report={"findings":[{"code":"JWT-ALG-NONE","severity":"critical","title":"none","detail":"x","confidence":"indicator"}]}
  out=correlate_report(report,{"JWT-ALG-NONE":"high"})
  self.assertEqual(out["findings"][0]["severity"],"high")
  self.assertEqual(out["findings"][0]["original_severity"],"critical")
  self.assertEqual(out["findings"][0]["confidence"],"indicator")
  self.assertEqual(report["findings"][0]["severity"],"critical")
 def test_invalid_override_rejected(self):
  with self.assertRaises(JWTError): correlate_report({"findings":[]},{"X":"urgent"})
 def test_nested_findings_counted(self):
  out=correlate_report({"authorized_endpoint_comparison":{"findings":[{"code":"API-JWT-INVALID-TOKEN-ACCEPTED","severity":"high","title":"x","detail":"y"}]}})
  self.assertEqual(out["finding_summary"]["total"],1)
 def test_nonfinite_numeric_date_rejected(self):
  header=enc({"alg":"HS256"}); payload=b64url_encode(b'{"exp":NaN}')
  with self.assertRaises(JWTError): parse_token(header+"."+payload+".c2ln")
 def test_non_object_json_rejected(self):
  header=enc({"alg":"HS256"}); payload=b64url_encode(b'[]')
  with self.assertRaises(JWTError): parse_token(header+"."+payload+".c2ln")
if __name__=="__main__": unittest.main()
