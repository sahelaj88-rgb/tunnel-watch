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

class DiscoveryTests(unittest.TestCase):
    def addresses(self, links):
        import json
        with patch.object(watch, "run_remote", return_value=(0, json.dumps(links))):
            return watch.tunnel_addresses(None)

    def link(self, name, local, bits=30, kind="tun", **extra):
        return {"ifname": name, "linkinfo": {"info_kind": kind},
                "addr_info": [{"family": "inet", "local": local,
                               "prefixlen": bits, **extra}]}

    def test_pair_excludes_ordinary_interfaces(self):
        left = self.addresses([self.link("tun0", "10.0.0.1"),
                               self.link("eth0", "10.0.0.1", kind="veth")])
        right = self.addresses([self.link("tun7", "10.0.0.2")])
        self.assertEqual(watch.find_pairs(left, right),
                         [(("tun0", "10.0.0.2"), ("tun7", "10.0.0.1"))])

    def test_point_to_point_and_ambiguity(self):
        left = self.addresses([self.link("tun0", "10.0.0.1", 32, peer="10.8.0.1")])
        right = self.addresses([self.link("tun9", "10.8.0.1", 32, peer="10.0.0.1")])
        self.assertEqual(len(watch.find_pairs(left, right)), 1)
        with patch.object(watch, "tunnel_addresses", side_effect=[left + [
                ("tun1", *left[0][1:])], right]):
            pings = {"Iran": None, "Abroad": None}
            self.assertFalse(watch.auto_targets({"Iran": 1, "Abroad": 2}, pings))
            self.assertEqual(pings["Iran"][0], "Discovery")
