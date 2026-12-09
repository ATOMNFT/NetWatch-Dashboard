"""Pulse dashboard API integration tests."""
import os
import tempfile
import unittest
from unittest.mock import patch
import guardian
import app as server


class PulseDashboardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = patch.object(guardian, "DB_PATH", os.path.join(tmp.name, "db.sqlite3"))
        p.start()
        self.addCleanup(p.stop)
        p = patch.object(server, "NETWATCH_PASSWORD", "")
        p.start()
        self.addCleanup(p.stop)
        guardian.init_db()
        self.client = server.app.test_client()
        self.target = "192.168.1.0/24"
        self.coverage = "a" * 64

    def scan(self, ports=(80,), coverage=None):
        guardian.record_scan(self.target, [{"ip":"192.168.1.2", "mac":"AA:BB:CC:DD:EE:FF",
            "ports":[{"port":p} for p in ports]}], [], coverage=coverage or self.coverage)

    def get(self, **params):
        response = self.client.get("/api/pulse", query_string=params)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        return response.get_json()

    def test_empty_and_learning(self):
        self.assertIsNone(self.get()["stability"])
        self.scan()
        data = self.get()
        self.assertTrue(data["learning"])
        self.assertEqual(data["counts"]["learning"], 1)

    def test_profiles_and_anomaly_counts(self):
        for _ in range(5):
            self.scan()
        self.assertEqual(self.get()["stability"], 100)
        self.scan((80,443))
        guardian.update_profile("mac:AA:BB:CC:DD:EE:FF", True, "Printer")
        data = self.get()
        self.assertEqual(data["counts"]["active"], 1)
        self.assertEqual(data["severity_counts"]["moderate"], 1)
        self.assertEqual(data["stability"], 0)
        self.assertEqual(data["devices"][0]["name"], "Printer")
        self.assertEqual(data["events"][0]["evidence"][0]["subject"], "tcp/443")
        self.scan()
        self.assertEqual(self.get()["counts"]["resolved"], 1)

    def test_scope_selection_and_validation(self):
        self.scan()
        self.scan(coverage="b"*64)
        self.assertEqual(self.get()["scope"]["coverage"], "b"*64)
        self.assertEqual(self.get(target=self.target, coverage=self.coverage)["sample_count"], 1)
        self.assertIsNone(self.get(target=self.target, coverage="c"*64)["scope"])
        self.assertEqual(self.client.get("/api/pulse?coverage=bad").status_code, 400)
        self.assertEqual(self.client.get("/api/pulse?target=bad!").status_code, 400)

    def test_auth_and_template(self):
        with patch.object(server, "NETWATCH_PASSWORD", "secret"):
            self.assertEqual(self.client.get("/api/pulse").status_code, 401)
        with patch.object(server, "infer_local_subnet", return_value=self.target):
            html = self.client.get("/").get_data(as_text=True)
        self.assertIn('id="pulseView"', html)
        self.assertIn('js/pulse.js', html)
