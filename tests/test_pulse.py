"""Pulse rolling baseline and migration regression tests."""
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import guardian
import pulse


class PulseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        p = patch.object(guardian, "DB_PATH", os.path.join(temp.name, "guardian.sqlite3"))
        p.start()
        self.addCleanup(p.stop)
        guardian.init_db()
        self.coverage = pulse.coverage_key(["nmap", "--top-ports", "100", "192.168.1.0/24"])

    def host(self, ports=(80,), ip="192.168.1.2"):
        return {"ip": ip, "mac": "AA:BB:CC:DD:EE:FF",
                "ports": [{"port": p, "proto": "tcp"} for p in ports]}

    def record(self, devices, target="lan", coverage=None):
        guardian.record_scan(target, devices, [], coverage=coverage or self.coverage)

    def read(self, target="lan", coverage=None, before_id=None):
        with guardian.connect() as con:
            return pulse.baseline(con, target, coverage or self.coverage, before_id)

    def test_learning_and_frequency(self):
        for _ in range(4):
            self.record([self.host()])
        self.assertTrue(self.read()["learning"])
        self.record([self.host((80, 443))])
        self.record([])
        b = self.read()
        self.assertFalse(b["learning"])
        d = b["devices"]["mac:AA:BB:CC:DD:EE:FF"]
        self.assertFalse(d["learning"])
        self.assertAlmostEqual(d["presence_frequency"], 5/6)
        self.assertAlmostEqual(d["port_frequency"]["tcp/443"], 1/5)

    def test_scope_and_legacy_scans(self):
        self.record([self.host()])
        self.record([self.host()], target="other")
        self.record([self.host()], coverage="different")
        guardian.record_scan("lan", [self.host()], [])
        self.assertEqual(self.read()["sample_count"], 1)
        self.assertEqual(self.read("other")["sample_count"], 1)
        self.assertEqual(self.read(coverage="different")["sample_count"], 1)

    def test_window_and_candidate_exclusion(self):
        for _ in range(35):
            self.record([self.host()])
        self.assertEqual(self.read()["sample_count"], 30)
        with guardian.connect() as con:
            latest = con.execute("SELECT MAX(id) FROM pulse_observations").fetchone()[0]
        self.assertEqual(self.read(before_id=latest)["sample_count"], 29)

    def test_migration_preserves_legacy_data(self):
        guardian.record_scan("lan", [self.host()], [])
        guardian.update_profile("mac:AA:BB:CC:DD:EE:FF", True, "Printer")
        with guardian.connect() as con:
            con.execute("DROP TABLE pulse_observations")
        guardian.init_db()
        guardian.init_db()
        self.assertEqual(self.read()["sample_count"], 0)
        self.assertEqual(guardian.guardian_status("lan")["devices"][0]["guardian_name"], "Printer")
        self.assertEqual(len(guardian.guardian_status("lan")["history"]), 1)
        self.record([self.host()])
        self.assertEqual(self.read()["sample_count"], 1)

    def test_coverage_changes(self):
        self.assertNotEqual(pulse.coverage_key(["nmap", "-p", "80"]),
                            pulse.coverage_key(["nmap", "-p", "443"]))

    def test_global_retention(self):
        with patch.object(pulse, "MAX_OBSERVATIONS", 3):
            for i in range(5):
                self.record([self.host()], target=str(i))
        with guardian.connect() as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM pulse_observations").fetchone()[0], 3)
