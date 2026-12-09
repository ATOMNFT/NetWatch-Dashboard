"""Regression tests for Pulse scoring and episode persistence."""
import os
import tempfile
import unittest
from unittest.mock import patch
import guardian
import pulse


class AnomalyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = patch.object(guardian, "DB_PATH", os.path.join(tmp.name, "db.sqlite3"))
        p.start()
        self.addCleanup(p.stop)
        guardian.init_db()

    def host(self, ports=(80,), ip="192.168.1.2", mac="AA:BB:CC:DD:EE:FF"):
        return {"ip": ip, "mac": mac, "ports": [{"port": p} for p in ports]}

    def scan(self, hosts, coverage="a", target="lan"):
        guardian.record_scan(target, hosts, [], coverage=coverage)

    def history(self, coverage="a", target="lan"):
        with guardian.connect() as con:
            return pulse.anomaly_history(con, target, coverage)

    def learn(self):
        for _ in range(5):
            self.scan([self.host()])

    def test_learning_suppression(self):
        for _ in range(5):
            self.scan([self.host()])
        self.assertEqual(self.history(), [])

    def test_prior_baseline_and_evidence(self):
        self.learn()
        self.scan([self.host((80, 443), "192.168.1.3")])
        e = self.history()[0]
        self.assertEqual(e["score"], 50)
        self.assertEqual(e["severity"], "high")
        self.assertEqual({x["kind"] for x in e["evidence"]},
                         {"unseen_port", "unexpected_ip", "multiple_deviations"})
        self.assertEqual(e["evidence"][0]["samples"], 5)

    def test_duplicate_port_episode_and_recurrence(self):
        self.learn()
        self.scan([self.host((80, 443))])
        self.scan([self.host((80, 443))])
        h = self.history()
        self.assertEqual(len(h), 1)
        self.assertEqual(h[0]["occurrences"], 2)
        self.assertEqual(h[0]["score"], 15)
        self.scan([self.host()])
        self.assertIsNotNone(self.history()[0]["resolved_at"])
        for _ in range(5):
            self.scan([self.host()])
        self.scan([self.host((80, 443))])
        self.assertEqual(len(self.history()), 2)

    def test_new_and_missing(self):
        self.learn()
        self.scan([self.host(ip="192.168.1.4", mac="11:22:33:44:55:66")])
        self.assertEqual(sorted(e["score"] for e in self.history()), [20, 40])

    def test_scope_isolation_and_migration(self):
        self.learn()
        self.scan([self.host((80, 443))])
        self.scan([], coverage="b")
        self.scan([], target="other")
        guardian.init_db()
        self.assertEqual(len(self.history()), 1)
        self.assertIsNone(self.history()[0]["resolved_at"])
        self.assertEqual(self.history("b"), [])
        self.assertEqual(self.history(target="other"), [])

    def test_score_cap_and_ip_fallback(self):
        self.learn()
        self.scan([self.host((80, 21, 22, 23, 25))])
        self.assertEqual(self.history()[0]["score"], 100)
        prior = {"learning": False, "sample_count": 5, "devices": {
            "ip:x": {"learning": False, "observations": 5, "presence_frequency": 1,
                     "port_frequency": {}, "ip_frequency": {"x": 1}}}}
        self.assertEqual(pulse.score_observation(prior, {"ip:x": {"ip": "y", "ports": []}}), [])

    def test_retention(self):
        self.learn()
        with patch.object(pulse, "MAX_ANOMALIES", 1):
            self.scan([self.host((80, 443))])
            self.scan([self.host((80, 22))])
        self.assertEqual(len(self.history()), 1)
        self.assertIsNone(self.history()[0]["resolved_at"])

    def test_additive_phase_two_migration(self):
        self.learn()
        with guardian.connect() as con:
            con.execute("DROP TABLE pulse_anomalies")
        guardian.init_db()
        self.scan([self.host((80, 443))])
        self.assertEqual(self.history()[0]["score"], 30)
