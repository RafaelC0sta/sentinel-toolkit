"""Own tests - shared helpers (utils.py). IDs (U.., R..) are the rows of TEST_PLAN.md.

Offline, standard library only. Run from the sentinel folder:
    python -m unittest discover -s my_tests -v
"""

import copy
import csv
import hashlib
import hmac
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime


# my_tests/ is not inside tests/, so add the project folder to the import path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import utils

KEY = b"fixed-test-key"
NOW = datetime(2027, 1, 15, 14, 32, 10)


class TestPseudonymize(unittest.TestCase):
    def test_u01_format(self):
        self.assertRegex(utils.pseudonymize("jsilva", KEY, "USR"), r"^USR_[0-9a-f]{8}$")

    def test_u02_is_hmac_sha256(self):
        digest = hmac.new(KEY, b"jsilva", hashlib.sha256).hexdigest()
        self.assertEqual(utils.pseudonymize("jsilva", KEY, "USR"), "USR_" + digest[:8])

    def test_u03_stable(self):
        self.assertEqual(utils.pseudonymize("jsilva", KEY, "USR"),
                         utils.pseudonymize("jsilva", KEY, "USR"))

    def test_u04_other_key(self):
        self.assertNotEqual(utils.pseudonymize("jsilva", KEY, "USR"),
                            utils.pseudonymize("jsilva", b"other-test-key", "USR"))

    def test_u02_value_that_is_not_text(self):
        self.assertEqual(utils.pseudonymize(123, KEY, "USR"),
                         utils.pseudonymize("123", KEY, "USR"))


class TestIsInternalIp(unittest.TestCase):
    def test_u05_internal(self):
        for value in ("10.0.0.5", "172.16.3.4", "172.31.255.255", "192.168.1.1",
                      "127.0.0.1", "fd00::1", "fe80::1"):
            with self.subTest(value=value):
                self.assertTrue(utils.is_internal_ip(value))

    def test_u06_public_and_text(self):
        for value in ("8.8.8.8", "172.32.0.1", "203.0.113.50", "2001:4860::8888",
                      "servidor.lab", ""):
            with self.subTest(value=value):
                self.assertFalse(utils.is_internal_ip(value))


class TestPseudonymizeRecords(unittest.TestCase):
    def test_u07_user_always_replaced(self):
        result = utils.pseudonymize_records([{"user": "jsilva"}], KEY)
        self.assertEqual(result[0]["user"], utils.pseudonymize("jsilva", KEY, "USR"))

    def test_u08_internal_ip_fields(self):
        for field in ("ip", "host", "src_ip", "dest_ip"):
            with self.subTest(field=field):
                result = utils.pseudonymize_records([{field: "10.0.0.25"}], KEY)
                self.assertEqual(result[0][field],
                                 utils.pseudonymize("10.0.0.25", KEY, "IP"))

    def test_u09_public_ip_and_host_name_unchanged(self):
        records = [{"ip": "203.0.113.50", "host": "servidor.lab"}]
        self.assertEqual(utils.pseudonymize_records(records, KEY), records)

    def test_u10_other_fields_copied(self):
        records = [{"attempts": 5, "signature": "ET SCAN", "note": "10.0.0.1"}]
        self.assertEqual(utils.pseudonymize_records(records, KEY), records)

    def test_u11_originals_not_modified(self):
        records = [{"user": "jsilva", "ip": "10.0.0.25"}]
        original = copy.deepcopy(records)
        utils.pseudonymize_records(records, KEY)
        self.assertEqual(records, original)

    def test_u12_empty(self):
        self.assertEqual(utils.pseudonymize_records([], KEY), [])


class TestReports(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        # cleanups run in reverse order: leave the folder before removing it
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder.name)
        self.reports = os.path.join(folder.name, "out")

    def test_r01_file_name(self):
        self.assertEqual(utils.report_filename("portscan", "json", NOW),
                         "portscan_20270115_143210.json")

    def test_r02_invalid_format(self):
        with self.assertRaises(ValueError):
            utils.report_filename("portscan", "xml", NOW)

    def test_r03_json_creates_folder(self):
        data = [{"a": 1}]
        path = utils.save_report(data, "t", "json", self.reports, NOW)
        self.assertEqual(path, os.path.join(self.reports, "t_20270115_143210.json"))
        with open(path, encoding="utf-8") as f:
            self.assertEqual(json.load(f), data)

    def test_r04_json_dictionary(self):
        path = utils.save_report({"a": 1}, "t", "json", self.reports, NOW)
        with open(path, encoding="utf-8") as f:
            self.assertEqual(json.load(f), {"a": 1})

    def test_r05_r06_same_second(self):
        for case, folder in (("R05 absolute", self.reports), ("R06 relative", "reports")):
            with self.subTest(case=case):
                first = utils.save_report([{"n": 1}], "t", "json", folder, NOW)
                second = utils.save_report([{"n": 2}], "t", "json", folder, NOW)
                self.assertEqual(second, os.path.join(folder, "t_20270115_143210_2.json"))
                with open(first, encoding="utf-8") as f:
                    self.assertEqual(json.load(f), [{"n": 1}])
        self.assertFalse(os.path.exists(os.path.join("reports", "reports")))

    def read_csv(self, data):
        path = utils.save_report(data, "t", "csv", self.reports, NOW)
        with open(path, encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))

    def test_r07_csv(self):
        data = [{"host": "a", "note": "x, y"}, {"host": "b", "note": "é"}]
        self.assertEqual(self.read_csv(data), data)

    def test_r08_csv_invalid_data(self):
        for data in ([], {"a": 1}, [{"a": 1}, 5]):
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    utils.save_report(data, "t", "csv", self.reports, NOW)
                self.assertFalse(os.path.exists(self.reports))

    def test_r09_csv_formula_injection(self):
        data = [{"a": "=1+1", "b": "@x", "c": "+1", "d": "-1", "e": -5, "f": "normal"}]
        self.assertEqual(self.read_csv(data), [
            {"a": "'=1+1", "b": "'@x", "c": "'+1", "d": "'-1", "e": "-5", "f": "normal"}])

    def test_r10_csv_extra_keys(self):
        with self.assertRaises(ValueError):
            utils.save_report([{"a": 1}, {"a": 2, "b": 3}], "t", "csv", self.reports, NOW)


if __name__ == "__main__":
    unittest.main()
