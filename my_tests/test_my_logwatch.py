"""Own tests - T3 log analyser (logwatch.py).

Offline, standard library only. Run from the sentinel folder:
    python -m unittest discover -s my_tests -v
TEST_PLAN.md has no rows for T3 yet, so these tests have no plan IDs.
"""

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta


# my_tests/ is not inside tests/, so add the project folder to the import path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import logwatch

START = datetime(2026, 12, 11, 14, 0, 0)
FAILED = ("Dec 11 14:00:{:02d} srv sshd[1]: Failed password for root "
          "from 10.0.0.5 port 2222 ssh2")


def events(ip, *seconds):
    """Build failed-login events for ip at START + each number of seconds."""
    return [{"ip": ip, "timestamp": START + timedelta(seconds=s)} for s in seconds]


def write_file(test, content):
    """Write bytes to a temporary file that is removed after the test."""
    folder = tempfile.TemporaryDirectory()
    test.addCleanup(folder.cleanup)
    path = os.path.join(folder.name, "sample.log")
    with open(path, "wb") as f:
        f.write(content)
    return path


class TestParseTimestamp(unittest.TestCase):
    def test_iso_ignores_fraction_and_zone(self):
        cases = (
            "2026-12-11T14:03:21 srv",
            "2026-12-11T14:03:21.123456+00:00 srv",
            "2026-12-11T14:03:21.5+05:00 srv",
        )
        for line in cases:
            with self.subTest(line=line):
                self.assertEqual(logwatch.parse_timestamp(line, 1999),
                                 datetime(2026, 12, 11, 14, 3, 21))

    def test_syslog_uses_given_year(self):
        self.assertEqual(logwatch.parse_timestamp("Dec 11 14:03:21 srv", 2025),
                         datetime(2025, 12, 11, 14, 3, 21))

    def test_syslog_single_digit_day(self):
        self.assertEqual(logwatch.parse_timestamp("Dec  1 00:00:05 srv", 2026),
                         datetime(2026, 12, 1, 0, 0, 5))

    def test_invalid(self):
        for line in ("Feb 30 10:00:00 srv", "2026-02-30T10:00:00", "#### corrupted",
                     "", "   Dec 11 14:03:21"):
            with self.subTest(line=line):
                self.assertIsNone(logwatch.parse_timestamp(line, 2026))


class TestParseAuthLine(unittest.TestCase):
    def test_failed_logins(self):
        cases = {
            "Failed password for root from 10.0.0.5 port 22 ssh2": ("root", "10.0.0.5"),
            "Failed publickey for ana from 10.0.0.6 port 22 ssh2": ("ana", "10.0.0.6"),
            "Failed password for invalid user bob from 10.0.0.7 port 22 ssh2":
                ("bob", "10.0.0.7"),
            "Failed password for root from 2001:db8::1 port 22 ssh2": ("root", "2001:db8::1"),
        }
        for message, (user, ip) in cases.items():
            with self.subTest(message=message):
                result = logwatch.parse_auth_line(f"Dec 11 14:03:21 srv sshd[1]: {message}", 2026)
                self.assertEqual((result["user"], result["ip"]), (user, ip))

    def test_port_is_int(self):
        result = logwatch.parse_auth_line(FAILED.format(0), 2026)
        self.assertEqual(result["port"], 2222)
        self.assertIsInstance(result["port"], int)

    def test_other_lines(self):
        cases = (
            "Dec 11 14:03:21 srv sshd[1]: Accepted password for ana from 10.0.0.5 port 22 ssh2",
            "Dec 11 14:03:21 srv sshd[1]: Invalid user bob from 10.0.0.5 port 22",
            "Failed password for root from 10.0.0.5 port 22 ssh2",      # no date
            "",
            "#### corrupted",
        )
        for line in cases:
            with self.subTest(line=line):
                self.assertIsNone(logwatch.parse_auth_line(line, 2026))

    def test_default_year_is_current(self):
        before = datetime.now().year
        result = logwatch.parse_auth_line(FAILED.format(0))
        self.assertIn(result["timestamp"].year, (before, datetime.now().year))


class TestParseAuthLog(unittest.TestCase):
    def test_empty_file(self):
        self.assertEqual(logwatch.parse_auth_log(write_file(self, b"")), [])

    def test_missing_file(self):
        path = write_file(self, b"") + ".missing"
        with self.assertRaises(OSError):
            logwatch.parse_auth_log(path)

    def test_invalid_utf8(self):
        content = b"\xff\xfe garbage\n" + FAILED.format(1).encode() + b" \xff\n"
        self.assertEqual(len(logwatch.parse_auth_log(write_file(self, content), 2026)), 1)

    def test_mixed_lines_keep_file_order(self):
        lines = (FAILED.format(30), "#### corrupted", "", FAILED.format(10))
        result = logwatch.parse_auth_log(write_file(self, "\n".join(lines).encode()), 2026)
        self.assertEqual([e["timestamp"].second for e in result], [30, 10])


class TestDetectBruteforce(unittest.TestCase):
    def test_exactly_threshold_does_not_alert(self):
        self.assertEqual(logwatch.detect_bruteforce(events("a", 0, 1, 2), 3, 60), [])

    def test_more_than_threshold_alerts(self):
        result = logwatch.detect_bruteforce(events("a", 0, 1, 2, 3), 3, 60)
        self.assertEqual(result[0]["attempts"], 4)

    def test_window_is_inclusive(self):
        self.assertEqual(len(logwatch.detect_bruteforce(events("a", 0, 60), 1, 60)), 1)

    def test_one_second_outside_window(self):
        self.assertEqual(logwatch.detect_bruteforce(events("a", 0, 61), 1, 60), [])

    def test_unordered_events(self):
        ordered = logwatch.detect_bruteforce(events("a", 0, 10, 20, 200), 2, 60)
        shuffled = logwatch.detect_bruteforce(events("a", 200, 20, 0, 10), 2, 60)
        self.assertEqual(shuffled, ordered)

    def test_sorted_by_ip(self):
        data = events("10.0.0.9", 0, 1) + events("10.0.0.1", 0, 1)
        result = logwatch.detect_bruteforce(data, 1, 60)
        self.assertEqual([a["ip"] for a in result], ["10.0.0.1", "10.0.0.9"])

    def test_tie_keeps_first_window(self):
        result = logwatch.detect_bruteforce(events("a", 0, 1, 500, 501), 1, 60)
        self.assertEqual(result[0]["first"], START.isoformat())

    def test_first_and_last_are_iso_text(self):
        result = logwatch.detect_bruteforce(events("a", 0, 5), 1, 60)
        self.assertEqual((result[0]["first"], result[0]["last"]),
                         ("2026-12-11T14:00:00", "2026-12-11T14:00:05"))

    def test_empty(self):
        self.assertEqual(logwatch.detect_bruteforce([]), [])

    def test_negative_window_known_behaviour(self):
        # not validated here: sentinel.py only accepts windows above 0
        with self.assertRaises(IndexError):
            logwatch.detect_bruteforce(events("a", 0, 1), 1, -1)


class TestParseEve(unittest.TestCase):
    def test_only_alerts(self):
        alert = {"event_type": "alert", "src_ip": "10.0.0.5"}
        lines = ("", "{bad json", "[1, 2]", "5", '{"event_type": "dns"}',
                 '{"src_ip": "10.0.0.5"}', json.dumps(alert))
        path = write_file(self, "\n".join(lines).encode())
        self.assertEqual(logwatch.parse_eve(path), [alert])

    def test_reads_utf8(self):
        content = '{"event_type": "alert", "alert": {"signature": "Acesso inválido"}}'
        result = logwatch.parse_eve(write_file(self, content.encode("utf-8")))
        self.assertEqual(result[0]["alert"]["signature"], "Acesso inválido")

    def test_missing_file(self):
        path = write_file(self, b"") + ".missing"
        with self.assertRaises(OSError):
            logwatch.parse_eve(path)


class TestEveStats(unittest.TestCase):
    def test_counts(self):
        alert = {"src_ip": "10.0.0.5", "alert": {"signature": "SCAN"}}
        self.assertEqual(logwatch.eve_stats([alert, alert]),
                         {"by_src_ip": {"10.0.0.5": 2}, "by_signature": {"SCAN": 2}})

    def test_missing_source(self):
        result = logwatch.eve_stats([{"alert": {"signature": "SCAN"}}])
        self.assertEqual(result["by_src_ip"], {"unknown": 1})

    def test_missing_signature(self):
        for alert in ({}, {"alert": None}, {"alert": {}}):
            with self.subTest(alert=alert):
                result = logwatch.eve_stats([alert])
                self.assertEqual(result["by_signature"], {"unknown": 1})

    def test_empty(self):
        self.assertEqual(logwatch.eve_stats([]), {"by_src_ip": {}, "by_signature": {}})


if __name__ == "__main__":
    unittest.main()
