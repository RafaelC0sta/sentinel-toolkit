"""Acceptance tests - T1 port scanner (portscan.py)."""

import os
import socket
import tempfile
import unittest
from unittest import mock

import helpers
import portscan


class TestParsePorts(unittest.TestCase):
    def test_valid(self):
        cases = {
            "22,80,443": [22, 80, 443],
            "20-22, 80": [20, 21, 22, 80],
            "80,80,79-81": [79, 80, 81],
            "65535": [65535],
            "1-3": [1, 2, 3],
        }
        for spec, expected in cases.items():
            with self.subTest(spec=spec):
                self.assertEqual(portscan.parse_ports(spec), expected)

    def test_invalid(self):
        for spec in ("", "   ", "0", "65536", "abc", "10-5", "1-2-3", "22,,80", "-5", "22,", "8o"):
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    portscan.parse_ports(spec)


class TestExpandTargets(unittest.TestCase):
    def test_cidr(self):
        self.assertEqual(portscan.expand_targets("10.0.0.0/30"), ["10.0.0.1", "10.0.0.2"])

    def test_single_address_cidr(self):
        self.assertEqual(portscan.expand_targets("10.0.0.7/32"), ["10.0.0.7"])

    def test_ipv6_cidr(self):
        self.assertEqual(portscan.expand_targets("2001:db8::/126"), ["2001:db8::1", "2001:db8::2", "2001:db8::3"])

    def test_single_host(self):
        self.assertEqual(portscan.expand_targets("10.0.0.5"), ["10.0.0.5"])
        self.assertEqual(portscan.expand_targets(" siem.cerberus.lab "), ["siem.cerberus.lab"])

    def test_invalid(self):
        for target in ("", "10.0.0.0/16", "10.0.0.300/24", "10.0.0.0/33"):
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    portscan.expand_targets(target)


class TestScanPort(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ssh = helpers.BannerServer(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
        cls.silent = helpers.BannerServer()

    @classmethod
    def tearDownClass(cls):
        cls.ssh.close()
        cls.silent.close()

    def test_open_with_banner(self):
        result = portscan.scan_port("127.0.0.1", self.ssh.port, 1.0)
        self.assertEqual(result, {"host": "127.0.0.1", "port": self.ssh.port, "state": "open",
                                  "banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"})

    def test_open_without_banner(self):
        result = portscan.scan_port("127.0.0.1", self.silent.port, 0.3)
        self.assertEqual(result["state"], "open")
        self.assertEqual(result["banner"], "")

    def test_closed(self):
        port = helpers.free_port()
        self.assertEqual(portscan.scan_port("127.0.0.1", port, 1.0)["state"], "closed")

    def test_unknown_host(self):
        result = portscan.scan_port("host.invalid", 80, 1.0)
        self.assertEqual(result["state"], "error")
        self.assertEqual(result["banner"], "")

    def test_no_answer_is_filtered(self):
        # A firewall that drops packets makes the connection time out.
        # The timeout is simulated so the test does not depend on the network.
        with mock.patch("portscan.socket.create_connection", side_effect=socket.timeout("timed out")):
            result = portscan.scan_port("10.0.0.10", 3389, 0.5)
        self.assertEqual(result, {"host": "10.0.0.10", "port": 3389, "state": "filtered", "banner": ""})

    def test_unreachable_network_is_error(self):
        with mock.patch("portscan.socket.create_connection", side_effect=OSError(101, "Network is unreachable")):
            self.assertEqual(portscan.scan_port("10.9.9.9", 22, 0.5)["state"], "error")

    def test_scan_order(self):
        closed = helpers.free_port()
        results = portscan.scan(["127.0.0.1"], [self.ssh.port, closed], 0.5)
        self.assertEqual([(r["port"], r["state"]) for r in results], [(self.ssh.port, "open"), (closed, "closed")])


class TestBaseline(unittest.TestCase):
    RESULTS = [
        {"host": "10.0.0.10", "port": 22, "state": "closed", "banner": ""},
        {"host": "10.0.0.10", "port": 389, "state": "open", "banner": ""},
        {"host": "10.0.0.10", "port": 3389, "state": "open", "banner": ""},
        {"host": "10.0.0.50", "port": 22, "state": "open", "banner": "SSH-2.0-OpenSSH_9.6"},
        {"host": "10.0.0.50", "port": 443, "state": "filtered", "banner": ""},
        {"host": "10.0.0.99", "port": 80, "state": "open", "banner": ""},
    ]

    def test_open_ports(self):
        self.assertEqual(portscan.open_ports(self.RESULTS),
                         {"10.0.0.10": [389, 3389], "10.0.0.50": [22], "10.0.0.99": [80]})

    def test_load_example(self):
        baseline = portscan.load_baseline(helpers.fixture("baseline_example.json"))
        self.assertEqual(baseline["10.0.0.50"], [22])
        self.assertEqual(len(baseline), 5)

    def test_load_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "bad.json")
            for content in ('{"10.0.0.10": "22"}', '["10.0.0.10"]', '{"10.0.0.10": [22,'):
                with self.subTest(content=content):
                    with open(bad, "w", encoding="utf-8") as f:
                        f.write(content)
                    with self.assertRaises(ValueError):
                        portscan.load_baseline(bad)

    def test_compare(self):
        baseline = {"10.0.0.10": [22, 389, 636], "10.0.0.50": [22, 443]}
        self.assertEqual(portscan.compare_baseline(self.RESULTS, baseline), {
            "10.0.0.10": {"unexpected_open": [3389], "expected_but_closed": [22]},
            "10.0.0.50": {"unexpected_open": [], "expected_but_closed": [443]},
        })

    def test_compare_host_not_scanned(self):
        self.assertEqual(portscan.compare_baseline(self.RESULTS, {"10.0.0.77": [22]}),
                         {"10.0.0.77": {"unexpected_open": [], "expected_but_closed": []}})


if __name__ == "__main__":
    unittest.main()
