import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from jwt_sentinel.cli import main
from jwt_sentinel.core import b64url_encode

class OfflineTests(unittest.TestCase):
    def test_cli_local_analysis_with_network_blocked(self):
        token = ".".join((b64url_encode(b'{"alg":"HS256"}'),b64url_encode(b'{"sub":"synthetic"}'),""))
        with patch("socket.socket",side_effect=AssertionError("unexpected network access")), tempfile.TemporaryDirectory() as folder:
            dest=Path(folder)/"report.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([token,"--json",str(dest)]),0)
            self.assertEqual(json.loads(dest.read_text())["claims"]["sub"],"synthetic")
    def test_oversized_file_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"oversize.txt"
            path.write_bytes(b"x"*1_048_577)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["--file",str(path)]),2)
    def test_remote_options_not_available(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as err:
            main(["--probe-url","https://example.invalid"])
        self.assertEqual(err.exception.code,2)
