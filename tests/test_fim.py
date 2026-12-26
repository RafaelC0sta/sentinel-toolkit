"""Acceptance tests - T4 integrity monitor and evidence hashing (fim.py)."""

import hashlib
import json
import os
import re
import tempfile
import unittest
from datetime import datetime, timezone

import helpers  # noqa: F401
import fim


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


class FimTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.a = os.path.join(self.root, "etc", "crontab")
        self.b = os.path.join(self.root, "etc", "cron.d", "backup")
        self.c = os.path.join(self.root, "Startup", "update.lnk")
        write(self.a, b"0 3 * * * root /usr/local/bin/backup.sh\n")
        write(self.b, b"CERBERUS\n")
        write(self.c, b"\x00\x01binary")

    def tearDown(self):
        for root, dirs, files in os.walk(self.root):
            for name in files:
                os.chmod(os.path.join(root, name), 0o600)
        self.tmp.cleanup()


class TestHash(FimTestCase):
    def test_known_value(self):
        self.assertEqual(fim.hash_file(self.b), hashlib.sha256(b"CERBERUS\n").hexdigest())

    def test_large_file(self):
        data = os.urandom(fim.CHUNK_SIZE * 3 + 17)
        path = os.path.join(self.root, "big.bin")
        write(path, data)
        self.assertEqual(fim.hash_file(path), hashlib.sha256(data).hexdigest())

    def test_empty_file(self):
        path = os.path.join(self.root, "empty")
        write(path, b"")
        self.assertEqual(fim.hash_file(path), hashlib.sha256(b"").hexdigest())

    def test_missing(self):
        with self.assertRaises(OSError):
            fim.hash_file(os.path.join(self.root, "nope"))


class TestBaseline(FimTestCase):
    def test_list_files(self):
        found = fim.list_files([os.path.join(self.root, "etc"), self.c, os.path.join(self.root, "missing")])
        self.assertEqual(found, sorted(os.path.abspath(p) for p in (self.a, self.b, self.c)))

    def test_create(self):
        baseline = fim.create_baseline([self.root])
        self.assertEqual(set(baseline), {os.path.abspath(p) for p in (self.a, self.b, self.c)})
        self.assertEqual(baseline[os.path.abspath(self.b)], hashlib.sha256(b"CERBERUS\n").hexdigest())

    def test_unreadable_file_is_skipped(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("running as root: permissions are not enforced")
        os.chmod(self.c, 0o000)
        baseline = fim.create_baseline([self.root])
        self.assertNotIn(os.path.abspath(self.c), baseline)
        self.assertEqual(len(baseline), 2)

    def test_save_and_load(self):
        baseline = fim.create_baseline([self.root])
        path = os.path.join(self.root, "baseline.json")
        fim.save_baseline(baseline, path)
        self.assertEqual(fim.load_baseline(path), baseline)

    def test_load_invalid(self):
        path = os.path.join(self.root, "bad.json")
        with open(path, "w") as f:
            json.dump(["not", "a", "dict"], f)
        with self.assertRaises(ValueError):
            fim.load_baseline(path)

    def test_compare(self):
        before = fim.create_baseline([self.root])
        write(self.a, b"* * * * * root /tmp/.x/beacon.sh\n")     # modified
        os.remove(self.b)                                         # removed
        new = os.path.join(self.root, "Startup", "evil.bat")
        write(new, b"powershell -enc ...")                        # new
        after = fim.create_baseline([self.root])
        self.assertEqual(fim.compare(before, after), {
            "new": [os.path.abspath(new)],
            "removed": [os.path.abspath(self.b)],
            "modified": [os.path.abspath(self.a)],
        })

    def test_compare_no_changes(self):
        baseline = fim.create_baseline([self.root])
        self.assertEqual(fim.compare(baseline, dict(baseline)), {"new": [], "removed": [], "modified": []})


class TestDetectionsAndEvidence(FimTestCase):
    def test_write_detections(self):
        log = os.path.join(self.root, "sentinel_fim.log")
        changes = {"new": ["/x/new"], "removed": [], "modified": ["/x/a", "/x/b"]}
        now = datetime(2027, 1, 15, 14, 32, 10, tzinfo=timezone.utc)
        self.assertEqual(fim.write_detections(changes, log, now), 3)
        self.assertEqual(fim.write_detections({"new": ["/x/other"], "removed": [], "modified": []}, log, now), 1)
        with open(log, encoding="utf-8") as f:
            lines = [json.loads(line) for line in f]
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[0], {"timestamp": "2027-01-15T14:32:10+00:00", "event": "fim",
                                    "change": "new", "path": "/x/new"})
        self.assertEqual([l["change"] for l in lines], ["new", "modified", "modified", "new"])

    def test_write_no_changes(self):
        log = os.path.join(self.root, "sentinel_fim.log")
        self.assertEqual(fim.write_detections({"new": [], "removed": [], "modified": []}, log), 0)

    def test_manifest(self):
        manifest = fim.evidence_manifest([os.path.join(self.root, "etc")], "  Analyst 1 ")
        self.assertEqual([m["file"] for m in manifest], sorted(os.path.abspath(p) for p in (self.a, self.b)))
        entry = [m for m in manifest if m["file"] == os.path.abspath(self.b)][0]
        self.assertEqual(set(entry), {"file", "size", "sha256", "timestamp", "analyst"})
        self.assertEqual(entry["size"], 9)
        self.assertEqual(entry["sha256"], hashlib.sha256(b"CERBERUS\n").hexdigest())
        self.assertEqual(entry["analyst"], "Analyst 1")
        self.assertRegex(entry["timestamp"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
        self.assertTrue(entry["timestamp"].endswith("+00:00"))

    def test_manifest_requires_analyst(self):
        for analyst in ("", "   "):
            with self.subTest(analyst=analyst):
                with self.assertRaises(ValueError):
                    fim.evidence_manifest([self.root], analyst)


if __name__ == "__main__":
    unittest.main()
