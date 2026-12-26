"""Acceptance tests - T3 log analyser (logwatch.py)."""

import os
import tempfile
import unittest
from datetime import datetime

import helpers
import logwatch

SYSLOG = "Dec 11 14:00:04 cerberus-ids sshd[1001]: Failed password for invalid user admin from 203.0.113.50 port 40001 ssh2"
ISO = "2026-12-11T15:00:03.123459+00:00 cerberus-dc sshd[2201]: Failed password for root from 10.0.0.25 port 44001 ssh2"


class TestParseLine(unittest.TestCase):
    def test_syslog_invalid_user(self):
        self.assertEqual(logwatch.parse_auth_line(SYSLOG, 2026), {
            "timestamp": datetime(2026, 12, 11, 14, 0, 4), "user": "admin", "ip": "203.0.113.50", "port": 40001})

    def test_iso(self):
        self.assertEqual(logwatch.parse_auth_line(ISO), {
            "timestamp": datetime(2026, 12, 11, 15, 0, 3), "user": "root", "ip": "10.0.0.25", "port": 44001})

    def test_publickey_and_ipv6(self):
        line = "Jan  5 09:15:00 host sshd[9]: Failed publickey for deploy from 2001:db8::10 port 43000 ssh2: RSA SHA256:x"
        event = logwatch.parse_auth_line(line, 2027)
        self.assertEqual(event["timestamp"], datetime(2027, 1, 5, 9, 15, 0))
        self.assertEqual((event["user"], event["ip"], event["port"]), ("deploy", "2001:db8::10", 43000))

    def test_other_lines(self):
        for line in ("Dec 11 14:01:00 h sshd[1]: Accepted password for jsilva from 10.0.0.25 port 50100 ssh2",
                     "Dec 11 14:02:00 h sshd[1]: Invalid user admin from 203.0.113.50 port 40100",
                     "#### corrupted line ####", "",
                     "Failed password for root from 203.0.113.99 port 1 ssh2"):
            with self.subTest(line=line):
                self.assertIsNone(logwatch.parse_auth_line(line, 2026))


class TestAuthLog(unittest.TestCase):
    def setUp(self):
        self.events = logwatch.parse_auth_log(helpers.fixture("auth.log"), 2026)

    def test_count(self):
        self.assertEqual(len(self.events), 29)

    def test_bruteforce_default(self):
        self.assertEqual(logwatch.detect_bruteforce(self.events, 5, 60), [
            {"ip": "192.0.2.44", "attempts": 6, "first": "2026-12-11T14:30:00", "last": "2026-12-11T14:31:00"},
            {"ip": "203.0.113.50", "attempts": 8, "first": "2026-12-11T14:00:00", "last": "2026-12-11T14:00:28"},
        ])

    def test_threshold_is_more_than(self):
        # 10.0.0.25 has exactly 5 failures in 48 s: not "more than 5"
        ips = [a["ip"] for a in logwatch.detect_bruteforce(self.events, 5, 60)]
        self.assertNotIn("10.0.0.25", ips)
        ips = [a["ip"] for a in logwatch.detect_bruteforce(self.events, 4, 60)]
        self.assertIn("10.0.0.25", ips)
        self.assertIn("2001:db8::10", [a["ip"] for a in logwatch.detect_bruteforce(self.events, 3, 60)])

    def test_higher_threshold(self):
        self.assertEqual([a["ip"] for a in logwatch.detect_bruteforce(self.events, 7, 60)], ["203.0.113.50"])
        self.assertEqual(logwatch.detect_bruteforce(self.events, 8, 60), [])

    def test_smaller_window(self):
        # 192.0.2.44: one failure every 12 s -> only 3 inside 30 s
        ips = [a["ip"] for a in logwatch.detect_bruteforce(self.events, 5, 30)]
        self.assertEqual(ips, ["203.0.113.50"])

    def test_empty(self):
        self.assertEqual(logwatch.detect_bruteforce([], 5, 60), [])

    def test_iso_log(self):
        events = logwatch.parse_auth_log(helpers.fixture("auth_iso.log"))
        self.assertEqual(len(events), 7)
        alerts = logwatch.detect_bruteforce(events, 5, 60)
        self.assertEqual([(a["ip"], a["attempts"]) for a in alerts], [("203.0.113.77", 7)])

    def test_empty_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "empty.log")
            open(path, "w").close()
            self.assertEqual(logwatch.parse_auth_log(path), [])

    def test_missing_file(self):
        with self.assertRaises(OSError):
            logwatch.parse_auth_log(os.path.join(helpers.FIXTURES, "does_not_exist.log"))


class TestEve(unittest.TestCase):
    def test_parse(self):
        alerts = logwatch.parse_eve(helpers.fixture("eve.json"))
        self.assertEqual(len(alerts), 7)
        self.assertTrue(all(a["event_type"] == "alert" for a in alerts))

    def test_stats(self):
        stats = logwatch.eve_stats(logwatch.parse_eve(helpers.fixture("eve.json")))
        self.assertEqual(stats, {
            "by_src_ip": {"203.0.113.50": 5, "10.0.0.99": 2},
            "by_signature": {"ET SCAN Potential SSH Scan": 3, "SENTINEL Possible SSH brute-force": 2,
                             "ET SCAN Suspicious inbound to mySQL port 3306": 1, "unknown": 1},
        })

    def test_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "eve.json")
            open(path, "w").close()
            self.assertEqual(logwatch.parse_eve(path), [])
        self.assertEqual(logwatch.eve_stats([]), {"by_src_ip": {}, "by_signature": {}})


if __name__ == "__main__":
    unittest.main()
