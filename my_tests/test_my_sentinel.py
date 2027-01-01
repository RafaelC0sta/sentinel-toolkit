"""Own tests - menu (sentinel.py), options 1, 2, 4, 5 and 9. IDs (M..) are rows of TEST_PLAN.md.

Offline, standard library only: input() is simulated and no connection is made.
    python -m unittest discover -s my_tests -v
"""

import contextlib
import glob
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock


# my_tests/ is not inside tests/, so add the project folder to the import path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import sentinel
import utils

TEST_KEY = "fixed-test-key"
INTERNAL = "10.0.0.5"
PUBLIC = "203.0.113.50"
FAILED = "Dec 11 14:00:0{} srv sshd[1]: Failed password for root from {} port 22 ssh2\n"


class MenuTestCase(unittest.TestCase):
    """Run every test inside an empty temporary folder, so reports/ is not the real one."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        # cleanups run in reverse order: leave the folder before removing it
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder.name)

    def run_with_input(self, function, inputs, *args):
        """Call function with simulated input. Return (result, printed text)."""
        output = io.StringIO()
        with mock.patch("builtins.input", side_effect=inputs), \
                contextlib.redirect_stdout(output):
            result = function(*args)
        return result, output.getvalue()

    def write(self, name, text):
        with open(name, "w", encoding="utf-8") as f:
            f.write(text)
        return name

    def report(self, tool):
        """Return the content of the only report of that tool."""
        paths = glob.glob(os.path.join("reports", f"{tool}_*.json"))
        self.assertEqual(len(paths), 1, paths)
        with open(paths[0], encoding="utf-8") as f:
            return json.load(f)

    def state(self, pseudo=False):
        return {"pseudo": pseudo, "key": TEST_KEY.encode()}


class TestQuestions(MenuTestCase):
    def check(self, function, inputs, expected):
        """Every input but the last is invalid: the question must be repeated."""
        with mock.patch("builtins.input", side_effect=inputs) as fake_input, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(function(), expected)
        self.assertEqual(fake_input.call_count, len(inputs))

    def test_m05_hosts(self):
        self.check(sentinel.ask_hosts, ["abc/24", "10.0.0.0/8", "", "127.0.0.1"], ["127.0.0.1"])

    def test_m06_ports(self):
        self.check(sentinel.ask_ports, ["abc", "0", "70000", "100-10", "", "80"], [80])

    def test_m07_timeout(self):
        self.check(sentinel.ask_timeout, ["abc", "-1", "0", "nan", "inf", "99", "31", "1.0"], 1.0)

    def test_window(self):
        self.check(sentinel.ask_window, ["abc", "0", "-3", "60"], 60)

    def test_threshold(self):
        self.check(sentinel.ask_threshold, ["abc", "-1", "5"], 5)

    def test_m13_baseline(self):
        self.write("bad.json", '{"a": "22"}')
        self.write("broken.json", "{")
        self.write("good.json", '{"127.0.0.1": [80]}')
        self.check(sentinel.ask_baseline,
                   ["missing.json", ".", "bad.json", "broken.json", "good.json"],
                   {"127.0.0.1": [80]})

    def test_log_files_are_asked_again_without_showing_the_path(self):
        self.write("empty.log", "")
        for function in (sentinel.ask_events, sentinel.ask_alerts):
            with self.subTest(function=function.__name__):
                result, output = self.run_with_input(function, ["secret-folder/x", "empty.log"])
                self.assertEqual(result, [])
                self.assertIn("Can't read that file.", output)
                self.assertNotIn("secret-folder", output)


class TestScanAndAudit(MenuTestCase):
    def results(self, host):
        return [{"host": host, "port": 80, "state": "open", "banner": ""}]

    def test_m04_scan_saves_report(self):
        with mock.patch("sentinel.portscan.scan", return_value=self.results("127.0.0.1")):
            _, output = self.run_with_input(
                sentinel.do_scan, ["127.0.0.1", "80", "1.0"], self.state())
        self.assertIn("1 open port(s).", output)
        self.assertEqual(self.report("portscan_scan"), self.results("127.0.0.1"))

    def test_m08_scan_pseudonymised(self):
        with mock.patch("sentinel.portscan.scan", return_value=self.results(INTERNAL)):
            _, output = self.run_with_input(
                sentinel.do_scan, [INTERNAL, "80", "1.0"], self.state(pseudo=True))
        self.assertRegex(self.report("portscan_scan")[0]["host"], r"^IP_[0-9a-f]{8}$")
        self.assertNotIn(TEST_KEY, output)

    def test_m12_audit_saves_report(self):
        self.write("base.json", '{"127.0.0.1": [443]}')
        with mock.patch("sentinel.portscan.scan", return_value=self.results("127.0.0.1")):
            _, output = self.run_with_input(
                sentinel.do_audit, ["base.json", "80,443"], self.state())
        self.assertIn("DEVIATION", output)
        self.assertEqual(self.report("portscan_baseline"), [{
            "host": "127.0.0.1", "status": "DEVIATION",
            "unexpected_open": [80], "expected_but_closed": []}])


class TestSsh(MenuTestCase):
    def run_ssh(self, threshold, pseudo=False):
        lines = [FAILED.format(n, ip) for ip in (INTERNAL, PUBLIC) for n in range(3)]
        self.write("auth.log", "".join(lines))
        _, output = self.run_with_input(
            sentinel.do_ssh, ["auth.log", threshold, "60"], self.state(pseudo))
        self.assertNotIn(TEST_KEY, output)
        return output

    def test_saves_report_with_original_values(self):
        output = self.run_ssh("2")
        self.assertIn("6 failed login(s); 2 source(s) above the threshold.", output)
        self.assertEqual([r["ip"] for r in self.report("ssh_log")], [INTERNAL, PUBLIC])

    def test_pseudonymised_report(self):
        self.run_ssh("2", pseudo=True)
        self.assertEqual([r["ip"] for r in self.report("ssh_log")],
                         [utils.pseudonymize(INTERNAL, TEST_KEY.encode(), "IP"), PUBLIC])

    def test_no_alerts_no_report(self):
        output = self.run_ssh("50")
        self.assertIn("No report saved.", output)
        self.assertFalse(os.path.exists("reports"))


class TestEve(MenuTestCase):
    def run_eve(self, events, pseudo=False):
        self.write("eve.json", "".join(json.dumps(e) + "\n" for e in events))
        _, output = self.run_with_input(sentinel.do_eve, ["eve.json"], self.state(pseudo))
        self.assertNotIn(TEST_KEY, output)
        return output

    def alerts(self):
        return [{"event_type": "alert", "src_ip": ip, "alert": {"signature": "SCAN"}}
                for ip in (INTERNAL, PUBLIC)]

    def test_saves_both_reports(self):
        self.run_eve(self.alerts())
        self.assertEqual(self.report("eve_src_ip"),
                         [{"src_ip": INTERNAL, "count": 1}, {"src_ip": PUBLIC, "count": 1}])
        self.assertEqual(self.report("eve_signature"), [{"signature": "SCAN", "count": 2}])

    def test_pseudonymised_report(self):
        self.run_eve(self.alerts(), pseudo=True)
        self.assertEqual([r["src_ip"] for r in self.report("eve_src_ip")],
                         [utils.pseudonymize(INTERNAL, TEST_KEY.encode(), "IP"), PUBLIC])

    def test_no_alerts_no_report(self):
        output = self.run_eve([{"event_type": "dns"}])
        self.assertIn("No report saved.", output)
        self.assertFalse(os.path.exists("reports"))


class TestMain(MenuTestCase):
    def setUp(self):
        super().setUp()
        # never use the real key, whatever the environment has
        patcher = mock.patch.dict(os.environ, {"SENTINEL_KEY": TEST_KEY})
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_main(self, inputs):
        _, output = self.run_with_input(sentinel.main, inputs)
        self.assertNotIn(TEST_KEY, output)
        return output

    def test_m03_invalid_option(self):
        for choice in ("x", "99", ""):
            with self.subTest(choice=choice):
                self.assertIn("Invalid option.", self.run_main([choice, "0"]))

    def test_m21_exit(self):
        self.assertIn("Bye.", self.run_main(["0"]))

    def test_m08_m11_option_9_toggles(self):
        output = self.run_main(["9", "9", "0"])
        self.assertEqual(output.count("Pseudonymisation: ON"), 1)
        self.assertEqual(output.count("Pseudonymisation: OFF"), 2)

    def test_m14_ctrl_c_returns_to_menu(self):
        output = self.run_main([KeyboardInterrupt, "0"])
        self.assertIn("User cancelled.", output)
        self.assertIn("Bye.", output)

    def test_m15_ctrl_c_in_a_question(self):
        output = self.run_main(["1", KeyboardInterrupt, "0"])
        self.assertIn("User cancelled.", output)
        self.assertIn("Bye.", output)

    def test_m17_end_of_input(self):
        self.assertIn("Input Closed. Bye", self.run_main([EOFError]))

    def test_m19_errors_in_an_option(self):
        for error in (ValueError("bad value"), OSError("cannot write")):
            with self.subTest(error=error):
                with mock.patch("sentinel.do_scan", side_effect=error):
                    output = self.run_main(["1", "0"])
                self.assertIn(str(error), output)
                self.assertIn("Bye.", output)


if __name__ == "__main__":
    unittest.main()
