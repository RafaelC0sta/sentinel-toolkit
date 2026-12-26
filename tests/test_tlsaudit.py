"""Acceptance tests - T2 TLS and service auditor (tlsaudit.py)."""

import unittest

import helpers
import tlsaudit


def statuses(checks):
    return {c["check"]: c["status"] for c in checks}


GOOD_VERSIONS = {"TLSv1": "rejected", "TLSv1_1": "rejected", "TLSv1_2": "accepted", "TLSv1_3": "accepted"}
GOOD_CERT = {"trusted": True, "self_signed": False, "hostname_match": True, "error": None,
             "subject": "misp.cerberus.lab", "issuer": "CERBERUS Root CA", "not_after": "Dec 11 12:00:00 2027 GMT",
             "days_left": 365}
SELF_SIGNED = {"trusted": False, "self_signed": True, "hostname_match": None,
               "error": "self-signed certificate", "subject": None, "issuer": None,
               "not_after": None, "days_left": None}


class TestHelpers(unittest.TestCase):
    def test_discloses_version(self):
        cases = {"Apache/2.4.58 (Ubuntu)": True, "nginx/1.24.0": True, "Microsoft-IIS/10.0": True,
                 "Apache": False, "nginx": False, "": False, None: False}
        for header, expected in cases.items():
            with self.subTest(header=header):
                self.assertEqual(tlsaudit.discloses_version(header), expected)


class TestEvaluate(unittest.TestCase):
    def test_order_and_fields(self):
        checks = tlsaudit.evaluate(GOOD_VERSIONS, GOOD_CERT, "Apache")
        self.assertEqual([c["check"] for c in checks],
                         ["TLSv1", "TLSv1_1", "modern_tls", "certificate_trusted",
                          "hostname_match", "certificate_expiry", "server_header"])
        for check in checks:
            self.assertEqual(set(check), {"check", "status", "detail"})
            self.assertTrue(check["detail"])

    def test_all_pass(self):
        result = statuses(tlsaudit.evaluate(GOOD_VERSIONS, GOOD_CERT, "Apache"))
        self.assertEqual(set(result.values()), {"PASS"})

    def test_obsolete_versions(self):
        versions = dict(GOOD_VERSIONS, TLSv1="accepted", TLSv1_1="untestable")
        result = statuses(tlsaudit.evaluate(versions, GOOD_CERT, None))
        self.assertEqual(result["TLSv1"], "FAIL")
        self.assertEqual(result["TLSv1_1"], "INCONCLUSIVE")

    def test_no_modern_tls(self):
        versions = dict(GOOD_VERSIONS, TLSv1_2="rejected", TLSv1_3="rejected")
        self.assertEqual(statuses(tlsaudit.evaluate(versions, GOOD_CERT, None))["modern_tls"], "FAIL")

    def test_only_tls13(self):
        versions = dict(GOOD_VERSIONS, TLSv1_2="rejected")
        self.assertEqual(statuses(tlsaudit.evaluate(versions, GOOD_CERT, None))["modern_tls"], "PASS")

    def test_self_signed(self):
        result = statuses(tlsaudit.evaluate(GOOD_VERSIONS, SELF_SIGNED, "Apache"))
        self.assertEqual(result["certificate_trusted"], "FAIL")
        self.assertEqual(result["hostname_match"], "INCONCLUSIVE")
        self.assertEqual(result["certificate_expiry"], "INCONCLUSIVE")

    def test_hostname_mismatch(self):
        cert = dict(GOOD_CERT, hostname_match=False)
        self.assertEqual(statuses(tlsaudit.evaluate(GOOD_VERSIONS, cert, None))["hostname_match"], "FAIL")

    def test_expiry(self):
        for days, expected in ((-3, "FAIL"), (0, "FAIL"), (29, "FAIL"), (30, "PASS"), (400, "PASS")):
            with self.subTest(days=days):
                cert = dict(GOOD_CERT, days_left=days)
                self.assertEqual(statuses(tlsaudit.evaluate(GOOD_VERSIONS, cert, None))["certificate_expiry"], expected)

    def test_server_header(self):
        result = statuses(tlsaudit.evaluate(GOOD_VERSIONS, GOOD_CERT, "Apache/2.4.58 (Ubuntu)"))
        self.assertEqual(result["server_header"], "FAIL")


class TestAgainstLocalServer(unittest.TestCase):
    """Uses a local HTTPS server with a self-signed certificate (CN=localhost)."""

    @classmethod
    def setUpClass(cls):
        cls.server = helpers.HTTPSServer("Apache/2.4.58 (Ubuntu)")
        cls.port = cls.server.port

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def test_versions(self):
        result = tlsaudit.check_tls_versions("127.0.0.1", self.port, 3)
        self.assertEqual(set(result), {"TLSv1", "TLSv1_1", "TLSv1_2", "TLSv1_3"})
        self.assertEqual(result["TLSv1_2"], "accepted")
        self.assertEqual(result["TLSv1_3"], "accepted")
        self.assertIn(result["TLSv1"], ("rejected", "untestable"))
        self.assertIn(result["TLSv1_1"], ("rejected", "untestable"))

    def test_version_unreachable(self):
        self.assertEqual(tlsaudit.probe_tls_version("127.0.0.1", helpers.free_port(), "TLSv1_2", 1), "error")

    def test_certificate_without_ca(self):
        info = tlsaudit.check_certificate("localhost", self.port, None, 3)
        self.assertFalse(info["trusted"])
        self.assertTrue(info["self_signed"])
        self.assertIsNone(info["hostname_match"])
        self.assertIsNone(info["days_left"])
        self.assertTrue(info["error"])

    def test_certificate_with_ca(self):
        info = tlsaudit.check_certificate("localhost", self.port, helpers.TLS_CERT, 3)
        self.assertTrue(info["trusted"])
        self.assertTrue(info["hostname_match"])
        self.assertEqual(info["subject"], "localhost")
        self.assertGreater(info["days_left"], 300)
        self.assertIsNone(info["error"])

    def test_certificate_wrong_name(self):
        info = tlsaudit.check_certificate("127.0.0.1", self.port, helpers.TLS_CERT, 3)
        self.assertTrue(info["trusted"])
        self.assertFalse(info["hostname_match"])
        self.assertIsNotNone(info["days_left"])

    def test_certificate_unreachable(self):
        with self.assertRaises(OSError):
            tlsaudit.check_certificate("127.0.0.1", helpers.free_port(), None, 1)

    def test_server_header(self):
        self.assertEqual(tlsaudit.get_server_header("127.0.0.1", self.port, 3), "Apache/2.4.58 (Ubuntu)")

    def test_audit(self):
        result = statuses(tlsaudit.audit("localhost", self.port, helpers.TLS_CERT, 3))
        self.assertEqual(result["modern_tls"], "PASS")
        self.assertEqual(result["certificate_trusted"], "PASS")
        self.assertEqual(result["hostname_match"], "PASS")
        self.assertEqual(result["certificate_expiry"], "PASS")
        self.assertEqual(result["server_header"], "FAIL")


if __name__ == "__main__":
    unittest.main()
