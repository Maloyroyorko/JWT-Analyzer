import tempfile, unittest
from pathlib import Path
from jwt_sentinel.report import write_html
class HtmlReportTests(unittest.TestCase):
 def test_untrusted_fields_are_escaped(self):
  report={"findings":[{"code":"JWT-X","severity":"high","title":"<script>alert(1)</script>","detail":"<img src=x onerror=alert(1)>"}]}
  with tempfile.TemporaryDirectory() as folder:
   path=Path(folder)/"report.html"; write_html(report,str(path)); content=path.read_text(encoding="utf-8")
   self.assertNotIn("<script>alert(1)</script>",content)
   self.assertIn("&lt;script&gt;",content)
   self.assertIn("&lt;img",content)
if __name__=="__main__": unittest.main()
