"""Own tests - T1 port scanner (portscan.py): parse_ports, expand_targets and host names.

Offline, standard library only. Run from the sentinel folder:
    python -m unittest discover -s my_tests -v
"""

import os
import sys
import unittest
import copy
import socket
import tempfile
from unittest import mock


# my_tests/ is not inside tests/, so add the project folder to the import path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import portscan

HOST = "10.0.0.10"      # never contacted: create_connection is always simulated
TIMEOUT = 0.2
CONNECT = "portscan.socket.create_connection"


class TestParsePorts(unittest.TestCase):
    def test_valid(self):
        cases = {
            "80": [80],
            "1": [1],                                   # lowest port
            "65535": [65535],                           # highest port
            "443,22,80": [22, 80, 443],                 # sorted output
            "22,22,22": [22],                           # duplicates removed
            "1-3": [1, 2, 3],
            "80-80": [80],                              # equal ends are not a reversed range
            "80,80,79-81": [79, 80, 81],                # port overlapping a range
            "20-22,80,8000-8001": [20, 21, 22, 80, 8000, 8001],
            "65534-65535": [65534, 65535],
        }
        for spec, expected in cases.items():
            with self.subTest(spec=spec):
                self.assertEqual(portscan.parse_ports(spec), expected)

    def test_spaces_are_ignored(self):
        cases = {
            " 80 ": [80],
            "22, 80": [22, 80],
            "20 - 22": [20, 21, 22],
            "20 - 22 , 80": [20, 21, 22, 80],
            "  1-3  ": [1, 2, 3],
        }
        for spec, expected in cases.items():
            with self.subTest(spec=spec):
                self.assertEqual(portscan.parse_ports(spec), expected)

    def test_returns_list_of_ints(self):
        result = portscan.parse_ports("80,22")
        self.assertIsInstance(result, list)
        self.assertTrue(all(isinstance(port, int) for port in result))

    def test_large_range(self):
        result = portscan.parse_ports("1-1024")
        self.assertEqual((len(result), result[0], result[-1]), (1024, 1, 1024))

    def test_invalid(self):
        invalid = (
            None, "", " ", "   ", "\t",                                   # empty
            "0", "65536", "70000", "99999999999", "0-5", "1-65536",       # out of range
            "abc", "80a", "a80", "8.5", "+5", "-5", "0x50", "1e3", "٣",   # not a number
            "80,", ",80", "80,,22", ",",                                  # bad list
            "1-2-3", "80-", "-80", "-", "1--3",                           # bad range
            "100-10", "2-1", "65535-1",                                   # reversed range
            "22,80,abc", "22,0,80", "22,100-10",                          # one bad part
            "1-99999999999999",                                           # must fail before expanding
        )
        for spec in invalid:
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    portscan.parse_ports(spec)


class TestExpandTargets(unittest.TestCase):
    def test_cidr(self):
        cases = {
            "10.0.0.0/30": ["10.0.0.1", "10.0.0.2"],    # network and broadcast excluded
            "10.0.0.0/31": ["10.0.0.0", "10.0.0.1"],    # point-to-point: both usable
            "10.0.0.7/32": ["10.0.0.7"],
            "::1/128": ["::1"],
            "192.168.1.0/29": [f"192.168.1.{n}" for n in range(1, 7)],
            "2001:db8::/126": ["2001:db8::1", "2001:db8::2", "2001:db8::3"],
        }
        for target, expected in cases.items():
            with self.subTest(target=target):
                self.assertEqual(portscan.expand_targets(target), expected)

    def test_single_ip(self):
        for target in ("10.0.0.1", "192.168.1.254", "127.0.0.1", "::1", "fe80::1"):
            with self.subTest(target=target):
                self.assertEqual(portscan.expand_targets(target), [target])

    def test_host_names(self):
        for target in ("localhost", "servidor.lab", "srv-01.lab", "srv_01", "a", "A.B.C"):
            with self.subTest(target=target):
                self.assertEqual(portscan.expand_targets(target), [target])

    def test_spaces_are_removed(self):
        cases = {
            "  10.0.0.1  ": ["10.0.0.1"],
            " servidor.lab ": ["servidor.lab"],
            "  10.0.0.0/30 ": ["10.0.0.1", "10.0.0.2"],
        }
        for target, expected in cases.items():
            with self.subTest(target=target):
                self.assertEqual(portscan.expand_targets(target), expected)

    def test_results_are_text(self):
        self.assertTrue(all(isinstance(h, str) for h in portscan.expand_targets("10.0.0.0/29")))

    def test_numeric_order(self):
        # "10.0.0.10" must come after "10.0.0.2": numeric order, not alphabetical
        hosts = portscan.expand_targets("10.0.0.0/28")
        self.assertEqual((len(hosts), hosts[0], hosts[1], hosts[-1]), (14, "10.0.0.1", "10.0.0.2", "10.0.0.14"))

    def test_limit(self):
        # MAX_HOSTS is 1024: a /22 (1022 hosts) is accepted, a /21 (2046 hosts) is not
        hosts = portscan.expand_targets("10.0.0.0/22")
        self.assertEqual((len(hosts), hosts[0], hosts[-1]), (1022, "10.0.0.1", "10.0.3.254"))
        for target in ("10.0.0.0/21", "10.0.0.0/16", "10.0.0.0/8", "0.0.0.0/0", "2001:db8::/64", "::/0"):
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    portscan.expand_targets(target)

    def test_invalid(self):
        invalid = (
            None, "", " ", "   ", "\t", "\n",                                          # empty
            "abc/24", "10.0.0.0/33", "10.0.0.0/-1", "10.0.0.0/", "/24",                # bad CIDR
            "10.0.0.0/abc", "::1/129", "10.0.0.0/30/30", "999.1.1.0/24",
            "10.0.0.5/24", "10.0.0.1/30",                                              # host bits set (strict)
            "10.0.0.1 10.0.0.2", "a;b", "a b", "rm -rf", "a..b", ".com", "abc.",       # bad host names
            "-abc", "abc-", "a.-b.c", "é.lab", "a$b", "a,b", "a" * 64 + ".lab", "a" * 254,
            "999.1.1.1", "10.0.0", "1.2.3.4.5", "256.0.0.1", "123",                    # badly written IPs
        )
        for target in invalid:
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    portscan.expand_targets(target)


class TestHostname(unittest.TestCase):
    def test_valid(self):
        for name in ("localhost", "servidor.lab", "srv-01.lab", "srv_01", "a",
                     "a" * 63 + ".lab", "x1.y2.z3", "UPPER.Case"):
            with self.subTest(name=name):
                self.assertTrue(portscan.is_valid_hostname(name))

    def test_invalid(self):
        for name in ("", None, "a b", "a;b", "a..b", ".a", "a.", "-a", "a-", "é",
                     "999.1.1.1", "123", "a" * 64, "a" * 254):
            with self.subTest(name=name):
                self.assertFalse(portscan.is_valid_hostname(name))

    def test_maximum_length(self):
        name = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])     # exactly 253 characters
        self.assertEqual(len(name), 253)
        self.assertTrue(portscan.is_valid_hostname(name))


def entry(host, port, state, banner=""):
    return {"host": host, "port": port, "state": state, "banner": banner}


class TestOpenPorts(unittest.TestCase):
    def test_groups_by_host(self):
        results = [entry("10.0.0.10", 389, "open"), entry("10.0.0.10", 22, "closed"),
                   entry("10.0.0.50", 22, "open", "SSH-2.0-OpenSSH"), entry("10.0.0.50", 443, "filtered"),
                   entry("10.0.0.99", 80, "open")]
        self.assertEqual(portscan.open_ports(results), {"10.0.0.10": [389], "10.0.0.50": [22], "10.0.0.99": [80]})

    def test_ports_are_sorted(self):
        results = [entry("a", 443, "open"), entry("a", 22, "open"), entry("a", 80, "open")]
        self.assertEqual(portscan.open_ports(results), {"a": [22, 80, 443]})

    def test_duplicates_are_removed(self):
        results = [entry("a", 80, "open"), entry("a", 80, "open")]
        self.assertEqual(portscan.open_ports(results), {"a": [80]})

    def test_no_open_ports(self):
        self.assertEqual(portscan.open_ports([]), {})
        for state in ("closed", "filtered", "error"):
            with self.subTest(state=state):
                self.assertEqual(portscan.open_ports([entry("a", 22, state)]), {})

    def test_host_without_open_ports_is_left_out(self):
        results = [entry("a", 22, "closed"), entry("b", 22, "open")]
        self.assertEqual(portscan.open_ports(results), {"b": [22]})


class TestLoadBaseline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "baseline.json")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, content):
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(self.path, mode) as f:
            f.write(content)

    def test_valid(self):
        cases = {
            '{"10.0.0.10": [22, 80], "10.0.0.50": [443]}': {"10.0.0.10": [22, 80], "10.0.0.50": [443]},
            '{"10.0.0.10": []}': {"10.0.0.10": []},      # host with no expected open ports
            "{}": {},
        }
        for content, expected in cases.items():
            with self.subTest(content=content):
                self.write(content)
                self.assertEqual(portscan.load_baseline(self.path), expected)

    def test_invalid_content(self):
        invalid = (
            '{"a": "22"}', '{"a": 22}', '["a"]', "null", "5", '"text"',        # wrong structure
            '{"a": [1.5]}', '{"a": ["22"]}', '{"a": [null]}', '{"a": [[22]]}',  # wrong port type
            '{"a": [true]}',                                                    # bool is not a port
            '{"a": [22,', "", "not json",                                       # not JSON
            b"\xff\xfe\x00",                                                    # not UTF-8
        )
        for content in invalid:
            with self.subTest(content=content):
                self.write(content)
                with self.assertRaises(ValueError):
                    portscan.load_baseline(self.path)

    def test_missing_file(self):
        with self.assertRaises(OSError):
            portscan.load_baseline(os.path.join(self.tmp.name, "does_not_exist.json"))

    def test_folder_instead_of_file(self):
        with self.assertRaises(OSError):
            portscan.load_baseline(self.tmp.name)


class TestCompareBaseline(unittest.TestCase):
    def test_no_differences(self):
        results = [entry("a", 22, "open"), entry("a", 80, "closed")]
        self.assertEqual(portscan.compare_baseline(results, {"a": [22]}),
                         {"a": {"unexpected_open": [], "expected_but_closed": []}})

    def test_unexpected_open(self):
        results = [entry("a", 22, "open"), entry("a", 3389, "open")]
        self.assertEqual(portscan.compare_baseline(results, {"a": [22]}),
                         {"a": {"unexpected_open": [3389], "expected_but_closed": []}})

    def test_expected_but_not_open(self):
        # closed, filtered and error all count as "not open"
        results = [entry("a", 22, "closed"), entry("a", 443, "filtered"), entry("a", 80, "error")]
        self.assertEqual(portscan.compare_baseline(results, {"a": [22, 80, 443]}),
                         {"a": {"unexpected_open": [], "expected_but_closed": [22, 80, 443]}})

    def test_port_not_scanned_is_ignored(self):
        results = [entry("a", 22, "closed")]
        self.assertEqual(portscan.compare_baseline(results, {"a": [22, 636]}),
                         {"a": {"unexpected_open": [], "expected_but_closed": [22]}})

    def test_lists_are_sorted(self):
        results = [entry("a", 9000, "open"), entry("a", 80, "open"), entry("a", 443, "closed"),
                   entry("a", 22, "closed")]
        self.assertEqual(portscan.compare_baseline(results, {"a": [443, 22]}),
                         {"a": {"unexpected_open": [80, 9000], "expected_but_closed": [22, 443]}})

    def test_host_not_scanned(self):
        self.assertEqual(portscan.compare_baseline([entry("a", 22, "open")], {"b": [22]}),
                         {"b": {"unexpected_open": [], "expected_but_closed": []}})

    def test_host_not_in_baseline_is_ignored(self):
        results = [entry("a", 22, "open"), entry("intruder", 4444, "open")]
        self.assertEqual(list(portscan.compare_baseline(results, {"a": [22]})), ["a"])

    def test_empty_inputs(self):
        self.assertEqual(portscan.compare_baseline([], {}), {})
        self.assertEqual(portscan.compare_baseline([entry("a", 22, "open")], {}), {})
        self.assertEqual(portscan.compare_baseline([], {"a": [22]}),
                         {"a": {"unexpected_open": [], "expected_but_closed": []}})

    def test_inputs_are_not_modified(self):
        results = [entry("a", 22, "open"), entry("a", 80, "closed")]
        baseline = {"a": [80, 22]}
        results_copy, baseline_copy = copy.deepcopy(results), copy.deepcopy(baseline)
        portscan.compare_baseline(results, baseline)
        self.assertEqual((results, baseline), (results_copy, baseline_copy))


class TestGrabBanner(unittest.TestCase):
    def setUp(self):
        self.client, self.server = socket.socketpair()
        self.addCleanup(self.client.close)
        self.addCleanup(self.server.close)

    def test_normal_banner(self):
        self.server.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        self.assertEqual(portscan.grab_banner(self.client, TIMEOUT), "SSH-2.0-OpenSSH_9.6")

    def test_closed_without_sending(self):
        self.server.close()
        self.assertEqual(portscan.grab_banner(self.client, TIMEOUT), "")

    def test_timeout(self):
        # the other side stays connected but silent
        self.assertEqual(portscan.grab_banner(self.client, 0.1), "")

    def test_invalid_bytes_are_replaced(self):
        self.server.sendall(b"\xff\xfeFTP ready\r\n")
        self.assertEqual(portscan.grab_banner(self.client, TIMEOUT), "\ufffd\ufffdFTP ready")

    def test_long_banner_is_truncated(self):
        self.server.sendall(b"A" * portscan.BANNER_SIZE + b"B" * 100)
        self.assertEqual(portscan.grab_banner(self.client, TIMEOUT), "A" * portscan.BANNER_SIZE)

    def test_connection_reset(self):
        # simulated: a real reset does not behave the same way on every system
        sock = mock.Mock()
        sock.recv.side_effect = ConnectionResetError("reset by peer")
        self.assertEqual(portscan.grab_banner(sock, TIMEOUT), "")
        sock.recv.assert_called_once_with(portscan.BANNER_SIZE)


class TestScanPort(unittest.TestCase):
    FAILURES = (
        (ConnectionRefusedError("refused"), "closed"),
        (socket.timeout("timed out"), "filtered"),
        (socket.gaierror(socket.EAI_NONAME, "unknown host"), "error"),
        (OSError(101, "Network is unreachable"), "error"),
        (ConnectionResetError("reset by peer"), "error"),
    )

    def fake_connection(self, received):
        """Return a simulated connected socket whose recv() gives the received bytes."""
        connection = mock.MagicMock()
        connection.__enter__.return_value = connection
        # a MagicMock result is truthy, and a truthy __exit__ would hide exceptions
        connection.__exit__.return_value = False
        connection.recv.return_value = received
        return connection

    def test_open(self):
        cases = {
            b"SSH-2.0-OpenSSH_9.6\r\n": "SSH-2.0-OpenSSH_9.6",
            b"": "",                                    # open, but no banner
        }
        for received, banner in cases.items():
            with self.subTest(received=received):
                with mock.patch(CONNECT, return_value=self.fake_connection(received)) as connect:
                    result = portscan.scan_port(HOST, 22, TIMEOUT)
                self.assertEqual(result, {"host": HOST, "port": 22, "state": "open", "banner": banner})
                connect.assert_called_once_with((HOST, 22), TIMEOUT)

    def test_not_open(self):
        # comparing the whole dictionary also checks that the banner is ''
        for error, state in self.FAILURES:
            with self.subTest(error=repr(error)):
                with mock.patch(CONNECT, side_effect=error):
                    result = portscan.scan_port(HOST, 443, TIMEOUT)
                self.assertEqual(result, {"host": HOST, "port": 443, "state": state, "banner": ""})

    def test_keys_and_types(self):
        expected_types = {"host": str, "port": int, "state": str, "banner": str}
        outcomes = [self.fake_connection(b"hello")]
        for error, _ in self.FAILURES:
            outcomes.append(error)
        for outcome in outcomes:
            with self.subTest(outcome=repr(outcome)):
                # a one-element list makes the mock return the item, or raise it if it is an exception
                with mock.patch(CONNECT, side_effect=[outcome]):
                    result = portscan.scan_port(HOST, 80, TIMEOUT)
                self.assertEqual({key: type(value) for key, value in result.items()}, expected_types)

    def test_socket_is_closed(self):
        connection = self.fake_connection(b"hello")
        with mock.patch(CONNECT, return_value=connection):
            portscan.scan_port(HOST, 22, TIMEOUT)
        connection.__exit__.assert_called_once_with(None, None, None)


class TestScan(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch("portscan.scan_port", side_effect=self.fake_scan_port)
        self.scan_port = patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def fake_scan_port(host, port, timeout=1.0):
        """Return a closed result for host and port without using the network."""
        return {"host": host, "port": port, "state": "closed", "banner": ""}

    def test_order(self):
        # neither list is sorted: scan must keep the order it receives
        results = portscan.scan(["10.0.0.2", "10.0.0.1"], [443, 22], TIMEOUT)
        self.assertEqual([(r["host"], r["port"]) for r in results],
                         [("10.0.0.2", 443), ("10.0.0.2", 22), ("10.0.0.1", 443), ("10.0.0.1", 22)])

    def test_empty_lists(self):
        for targets, ports in (([], [22, 80]), ([HOST], []), ([], [])):
            with self.subTest(targets=targets, ports=ports):
                self.assertEqual(portscan.scan(targets, ports, TIMEOUT), [])
        self.scan_port.assert_not_called()

    def test_timeout_is_passed(self):
        portscan.scan([HOST], [22, 80], 0.37)
        self.assertEqual(self.scan_port.call_count, 2)
        for call in self.scan_port.call_args_list:
            with self.subTest(call=call):
                # accept both a positional and a keyword timeout
                timeout = call.kwargs["timeout"] if "timeout" in call.kwargs else call.args[2]
                self.assertEqual(timeout, 0.37)

    def test_number_of_results(self):
        targets = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
        ports = [22, 80, 443, 8080]
        self.assertEqual(len(portscan.scan(targets, ports, TIMEOUT)), len(targets) * len(ports))




if __name__ == "__main__":
    unittest.main()