import tempfile
import unittest
from pathlib import Path
from jwt_sentinel.workspace import generate_symmetric_key, save_key_file, parse_json_draft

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
