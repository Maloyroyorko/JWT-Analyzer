"""Headless regression tests for local desktop result freshness."""
import json
import unittest
from unittest.mock import Mock, patch

try:
    from jwt_sentinel.gui import App
    from jwt_sentinel.core import b64url_encode
except ImportError:
    App = None

@unittest.skipIf(App is None, "Tkinter unavailable")
class DesktopFreshnessTests(unittest.TestCase):
    def setUp(self):
        self.app = object.__new__(App)
        self.app.token = Mock()
        self.app.issuer = Mock()
        self.app.audience = Mock()
        self.app.output = Mock()
        self.app.views = {name: Mock() for name in ('Summary', 'Header', 'Claims', 'Signature / JWE', 'Findings', 'Full report')}
        self.app.status = Mock()
        self.app.result = None
        self.app.result_input = None
        self.app.issuer.get.return_value = ""
        self.app.audience.get.return_value = ""
        self.app.token.get.return_value = self.token("first")
    def token(self, label):
        return ".".join([b64url_encode(json.dumps({"alg":"HS256"}).encode()),
                         b64url_encode(json.dumps({"sub":label}).encode()), ""])
    def test_changed_token_invalidates_export(self):
        self.app.analyze()
        self.assertTrue(self.app._has_current_result())
        self.app.token.get.return_value = self.token("second")
        with patch("jwt_sentinel.gui.filedialog.asksaveasfilename") as chooser:
            self.app.save_json()
            chooser.assert_not_called()
        self.assertIsNone(self.app.result)
    def test_changed_policy_invalidates_result(self):
        self.app.analyze()
        self.app.issuer.get.return_value = "changed"
        self.app._input_changed()
        self.assertIsNone(self.app.result)
    def test_failed_parse_clears_old_result(self):
        self.app.analyze()
        self.app.token.get.return_value = "bad"
        with patch("jwt_sentinel.gui.messagebox.showerror") as error:
            self.app.analyze()
            error.assert_called_once()
        self.assertIsNone(self.app.result)
        self.assertIsNone(self.app.result_input)
    def test_new_analysis_resets_verification(self):
        self.app.analyze()
        self.app.result.verified = True
        self.app.result.verification = "valid"
        self.app.analyze()
        self.assertFalse(self.app.result.verified)
        self.assertEqual(self.app.result.verification, "not_attempted")
