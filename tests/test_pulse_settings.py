import unittest
import sqlite3
from unittest.mock import patch
import pulse


class PulseSettingsTests(unittest.TestCase):
    def setUp(self):
        self.con = sqlite3.connect(":memory:")
        self.con.row_factory = sqlite3.Row
        self.addCleanup(self.con.close)
        pulse.init_schema(self.con)

    def test_validation(self):
        self.assertFalse(pulse.normalize_options({"enabled": False})["enabled"])
        for bad in ({"window": 2}, {"minimum_samples": 31}, {"notify": "false"}, {"sensitivity": "bad"}):
            with self.assertRaises(ValueError):
                pulse.normalize_options(bad)

    def test_custom_learning_and_disabled(self):
        opts = {"minimum_samples": 3, "window": 5}
        for i in range(8):
            pulse.record_observation(self.con, "lan", "a", "2026-12-09T00:00:00+00:00",
                [], lambda d: "", lambda d: [], opts)
        self.assertEqual(pulse.baseline(self.con, "lan", "a", options=opts)["sample_count"], 5)
        self.assertFalse(pulse.baseline(self.con, "lan", "a", options=opts)["learning"])
        pulse.record_observation(self.con, "lan", "a", "2026-12-09T00:00:00+00:00",
            [], lambda d: "", lambda d: [], {"enabled": False})
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM pulse_observations").fetchone()[0], 5)

    def test_sensitivity(self):
        prior = {"learning": False, "sample_count": 10, "devices": {"ip:x": {
            "learning": False, "observations": 10, "presence_frequency": 1,
            "port_frequency": {"tcp/80": .3}, "ip_frequency": {"x": 1}}}}
        current = {"ip:x": {"ports": ["tcp/80"], "ip": "x"}}
        self.assertEqual(pulse.score_observation(prior, current), [])
        self.assertEqual(pulse.score_observation(prior, current, {"sensitivity": "high"})[0]["score"], 15)

    def test_notification_claim_and_migration(self):
        item = {"device_key": "ip:x", "signature": "s", "score": 60, "evidence": []}
        pulse.reconcile_anomalies(self.con, "lan", "a", "2026-12-09", [item])
        self.assertEqual(pulse.claim_notifications(self.con, "lan", "a", {}), [])
        self.assertEqual(pulse.claim_notifications(self.con, "lan", "a", {"notify": True, "notify_level": "critical"}), [])
        self.assertEqual(len(pulse.claim_notifications(self.con, "lan", "a", {"notify": True})), 1)
        pulse.init_schema(self.con)
        self.assertEqual(pulse.claim_notifications(self.con, "lan", "a", {"notify": True}), [])

    def test_retention(self):
        item = {"device_key": "ip:x", "signature": "s", "score": 60, "evidence": []}
        pulse.reconcile_anomalies(self.con, "lan", "a", "2026-01-01T00:00:00+00:00", [item])
        pulse.reconcile_anomalies(self.con, "lan", "a", "2026-01-02T00:00:00+00:00", [])
        pulse.record_observation(self.con, "lan", "a", "2026-12-09T00:00:00+00:00",
            [], lambda d: "", lambda d: [], {"retention_days": 90})
        self.assertEqual(pulse.anomaly_history(self.con, "lan", "a"), [])

    def test_notification_configuration(self):
        with patch.dict("os.environ", {"PULSE_NTFY_URL": "http://localhost/topic", "PULSE_NTFY_TOKEN": "secret"}):
            with self.assertRaises(ValueError):
                pulse.send_notification("test")
        with patch.dict("os.environ", {"PULSE_NTFY_URL": "https://example.com/topic", "PULSE_NTFY_TOKEN": ""}):
            with patch("pulse.urllib.request.build_opener") as opener:
                opener.return_value.open.return_value.__enter__.return_value.status = 200
                pulse.send_notification("test")
                self.assertEqual(opener.return_value.open.call_args.args[0].data, b"test")
