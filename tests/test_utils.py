"""Acceptance tests - utils.py (pseudonymisation and reports)."""

import csv
import hashlib
import hmac
import json
import os
import re
import tempfile
import unittest
from datetime import datetime

import helpers  # noqa: F401  (adds the project folder to sys.path)
import utils

KEY = b"cerberus-test-key"


class TestPseudonymize(unittest.TestCase):
    def test_format(self):
        self.assertRegex(utils.pseudonymize("jsilva", KEY, "USR"), r"^USR_[0-9a-f]{8}$")

    def test_value_is_hmac_sha256(self):
        expected = hmac.new(KEY, b"jsilva", hashlib.sha256).hexdigest()[:8]
        self.assertEqual(utils.pseudonymize("jsilva", KEY, "USR"), f"USR_{expected}")

    def test_same_input_same_output(self):
        self.assertEqual(utils.pseudonymize("10.0.0.5", KEY, "IP"), utils.pseudonymize("10.0.0.5", KEY, "IP"))

    def test_different_key_different_output(self):
        self.assertNotEqual(utils.pseudonymize("jsilva", KEY, "USR"), utils.pseudonymize("jsilva", b"other", "USR"))


class TestInternalIP(unittest.TestCase):
    def test_internal(self):
        for ip in ("10.0.0.5", "172.16.3.4", "192.168.1.1", "127.0.0.1", "fd00::1", "fe80::1"):
            with self.subTest(ip=ip):
                self.assertTrue(utils.is_internal_ip(ip))

    def test_not_internal(self):
        for ip in ("8.8.8.8", "203.0.113.50", "172.32.0.1", "2001:4860::8888", "server.local", ""):
            with self.subTest(ip=ip):
                self.assertFalse(utils.is_internal_ip(ip))


class TestPseudonymizeRecords(unittest.TestCase):
    def setUp(self):
        self.records = [
            {"user": "jsilva", "ip": "10.0.0.25", "attempts": 5},
            {"user": "root", "ip": "203.0.113.50", "attempts": 8},
            {"src_ip": "192.168.1.7", "signature": "ET SCAN"},
        ]

    def test_fields(self):
        out = utils.pseudonymize_records(self.records, KEY)
        self.assertRegex(out[0]["user"], r"^USR_[0-9a-f]{8}$")
        self.assertRegex(out[0]["ip"], r"^IP_[0-9a-f]{8}$")
        self.assertEqual(out[0]["attempts"], 5)
        self.assertEqual(out[1]["ip"], "203.0.113.50")     # public: unchanged
        self.assertRegex(out[2]["src_ip"], r"^IP_[0-9a-f]{8}$")
        self.assertEqual(out[2]["signature"], "ET SCAN")

    def test_original_not_modified(self):
        utils.pseudonymize_records(self.records, KEY)
        self.assertEqual(self.records[0]["user"], "jsilva")
        self.assertEqual(self.records[0]["ip"], "10.0.0.25")

    def test_empty(self):
        self.assertEqual(utils.pseudonymize_records([], KEY), [])


class TestReports(unittest.TestCase):
    NOW = datetime(2027, 1, 15, 14, 32, 10)

    def test_filename(self):
        self.assertEqual(utils.report_filename("portscan", "json", self.NOW), "portscan_20270115_143210.json")
        self.assertEqual(utils.report_filename("evestats", "csv", self.NOW), "evestats_20270115_143210.csv")

    def test_filename_invalid_format(self):
        with self.assertRaises(ValueError):
            utils.report_filename("portscan", "xml", self.NOW)

    def test_save_json_creates_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = os.path.join(tmp, "reports")
            data = [{"host": "10.0.0.10", "port": 22, "state": "open"}]
            path = utils.save_report(data, "portscan", "json", folder, self.NOW)
            self.assertEqual(os.path.basename(path), "portscan_20270115_143210.json")
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f), data)

    def test_save_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = utils.save_report([{"a": 1}], "portscan", "json", tmp, self.NOW)
            second = utils.save_report([{"a": 2}], "portscan", "json", tmp, self.NOW)
            self.assertEqual(os.path.basename(second), "portscan_20270115_143210_2.json")
            with open(first, encoding="utf-8") as f:
                self.assertEqual(json.load(f), [{"a": 1}])

    def test_save_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = [{"ip": "203.0.113.50", "attempts": 8}, {"ip": "192.0.2.44", "attempts": 6}]
            path = utils.save_report(data, "sshbrute", "csv", tmp, self.NOW)
            with open(path, encoding="utf-8", newline="") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(rows, [{"ip": "203.0.113.50", "attempts": "8"}, {"ip": "192.0.2.44", "attempts": "6"}])

    def test_save_csv_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                utils.save_report([], "sshbrute", "csv", tmp, self.NOW)


if __name__ == "__main__":
    unittest.main()
