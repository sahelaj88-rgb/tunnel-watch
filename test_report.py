from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import tunnel_watch as watch


class ReportTests(unittest.TestCase):
    def test_capture_timeout_is_inconclusive(self):
        with patch.object(watch, "run_remote", return_value=(124, "0 packets captured")):
            status, _ = watch.observe(None, "192.0.2.1", "any")
        self.assertEqual(status, "Inconclusive")

    def test_skipped_checks_and_diagnostics(self):
        skipped = dict.fromkeys(("Iran", "Abroad"), ("Skipped", ""))
        capture = dict.fromkeys(skipped, ("Inconclusive", "<capture>"))
        with TemporaryDirectory() as folder:
            with patch.object(watch, "__file__", str(Path(folder) / "tunnel_watch.py")):
                page = watch.write_report("192.0.2.1", capture, skipped, skipped).read_text(encoding="utf-8")
        self.assertIn(watch.FA["Inconclusive"], page)
        self.assertIn(watch.FA["Skipped"], page)
        self.assertIn("&lt;capture&gt;", page)
