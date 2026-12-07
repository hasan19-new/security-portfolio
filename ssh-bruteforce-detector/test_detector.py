"""Run with:  python -m unittest -v"""
import os
import unittest

from detector import detect, parse_log

LOG = os.path.join(os.path.dirname(__file__), "sample_logs", "auth.log")


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.failed, self.accepted = parse_log(LOG, 2026)
        self.alerts = {a["source_ip"]: a for a in detect(self.failed, self.accepted, 5, 60)}

    def test_parses_all_lines(self):
        self.assertEqual(len(self.failed), 18)
        self.assertEqual(len(self.accepted), 2)

    def test_password_guessing(self):
        self.assertEqual(self.alerts["192.168.56.20"]["mitre_technique"], "T1110.001 Password Guessing")

    def test_password_spraying(self):
        self.assertEqual(self.alerts["203.0.113.45"]["mitre_technique"], "T1110.003 Password Spraying")

    def test_success_after_bruteforce_is_critical(self):
        self.assertEqual(self.alerts["192.168.56.30"]["severity"], "CRITICAL")

    def test_slow_failures_not_flagged(self):
        self.assertNotIn("198.51.100.7", self.alerts)


if __name__ == "__main__":
    unittest.main()
