import copy
import json
import os
import tempfile
import unittest
from unittest.mock import patch
import app as server
import guardian


class PulseHardeningTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for obj, name, value in (
            (guardian, "DB_PATH", os.path.join(tmp.name, "guardian.sqlite3")),
            (server, "SETTINGS_DIR", tmp.name),
            (server, "SETTINGS_FILE", os.path.join(tmp.name, "settings.json")),
            (server, "SETTINGS_STATE", copy.deepcopy(server.SETTINGS_STATE)),
            (server, "NETWATCH_PASSWORD", ""),
            (server, "NOTIFY_TEST_NEXT", 0.0),
        ):
            p = patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        guardian.init_db()

    def test_atomic_settings_preserve_previous_on_failure(self):
        server.save_settings({"pulse": {"enabled": True}})
        with patch.object(server.os, "replace", side_effect=OSError("simulated failure")):
            with self.assertRaises(OSError):
                server.save_settings({"pulse": {"enabled": False}})
        with open(server.SETTINGS_FILE) as fh:
            self.assertTrue(json.load(fh)["pulse"]["enabled"])
        self.assertTrue(server.current_settings()["pulse"]["enabled"])
        self.assertEqual(set(os.listdir(server.SETTINGS_DIR)), {"settings.json", "guardian.sqlite3"})

    def test_pulse_savepoint_preserves_guardian(self):
        def broken(con, *args):
            con.execute("INSERT INTO pulse_observations(target,coverage,observed_at,devices_json) VALUES('lan','a','now','{}')")
            raise RuntimeError("simulated failure")
        with patch.object(guardian.pulse, "record_observation", side_effect=broken):
            with self.assertLogs("guardian", level="ERROR"):
                guardian.record_scan("lan", [], [], coverage="a")
        with guardian.connect() as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM scans").fetchone()[0], 1)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM pulse_observations").fetchone()[0], 0)

    def test_notification_cooldown(self):
        client = server.app.test_client()
        with patch.object(server, "send_notification") as send, patch.object(server.time, "monotonic", side_effect=[100,101,131]):
            self.assertEqual(client.post("/api/pulse/notification-test").status_code, 200)
            response = client.post("/api/pulse/notification-test")
            self.assertEqual(response.status_code, 429)
            self.assertEqual(response.headers["Retry-After"], "29")
            self.assertEqual(client.post("/api/pulse/notification-test").status_code, 200)
            self.assertEqual(send.call_count, 2)

    def test_failed_notification_also_cools_down(self):
        client = server.app.test_client()
        with patch.object(server, "send_notification", side_effect=OSError), patch.object(server.time, "monotonic", return_value=100):
            self.assertEqual(client.post("/api/pulse/notification-test").status_code, 502)
            self.assertEqual(client.post("/api/pulse/notification-test").status_code, 429)

    def test_paused_status_empty_and_retained(self):
        server.save_settings({"pulse": {"enabled": False}})
        client = server.app.test_client()
        self.assertFalse(client.get("/api/pulse").get_json()["enabled"])
        guardian.record_scan("lan", [], [], coverage="a")
        data = client.get("/api/pulse").get_json()
        self.assertFalse(data["enabled"])
        self.assertEqual(data["sample_count"], 1)
