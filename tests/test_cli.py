import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from soc_triage.__main__ import main

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "synthetic-events.jsonl"


class CliTests(unittest.TestCase):
    def test_cli_workflow_and_export_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            db = str(Path(temp) / "demo.sqlite3")
            export = Path(temp)/"report.json"
            output = StringIO()
            with redirect_stdout(output), redirect_stderr(StringIO()):
                self.assertEqual(0, main(["--db",db,"ingest",str(EXAMPLE)]))
                self.assertEqual(0, main(["--db",db,"scan"]))
                self.assertEqual(0, main(["--db",db,"timeline"]))
                self.assertEqual(0, main(["--db",db,"export",str(export)]))
                self.assertEqual(1, main(["--db",db,"export",str(export)]))
            self.assertIn("4 alert(s)",output.getvalue())
            report=json.loads(export.read_text())
            self.assertEqual(7,len(report["events"]))
            output=StringIO()
            with redirect_stdout(output):
                self.assertEqual(0,main(["--db",db,"review",report["alerts"][0]["id"][:12],
                    "--analyst","demo-reviewer","--status","false_positive","--note","Verified user error"]))
                self.assertEqual(0,main(["--db",db,"timeline"]))
            self.assertIn("false_positive",output.getvalue())


if __name__ == "__main__":
    unittest.main()
