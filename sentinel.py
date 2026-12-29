"""Sentinel Toolkit - main program (starting version).

Menu-driven front end for the four tools. This version works, but it does NOT
validate what the user types and does NOT save reports. Your team must:

  1. validate every value typed by the user (IP address or CIDR range,
     ports between 1 and 65535, existing files and folders), asking again
     instead of crashing;
  2. save every result in the reports folder, with the date and time in the
     file name (utils.save_report), applying the pseudonymisation option
     (utils.pseudonymize_records) when it is ON.

Functions not implemented yet show "This function is not implemented yet."
"""

import os

import fim
import logwatch
import portscan
import tlsaudit
import utils

FIM_BASELINE = "fim_baseline.json"
FIM_LOG = "sentinel_fim.log"
DEFAULT_TIMEOUT = 1.0
MAX_TIMEOUT = 30.0
MENU = """
=========== SENTINEL TOOLKIT ===========
 1 - Port scan                     (T1)
 2 - Port audit against baseline   (T1)
 3 - TLS and service audit         (T2)
 4 - SSH brute-force analysis      (T3)
 5 - Suricata alert statistics     (T3)
 6 - Create integrity baseline     (T4)
 7 - Check integrity               (T4)
 8 - Evidence manifest             (T4)
 9 - Pseudonymisation: {state}
 0 - Exit
========================================"""


def get_key():
    """Return the pseudonymisation key from SENTINEL_KEY or a random one."""
    key = os.environ.get("SENTINEL_KEY")
    if key:
        return key.encode("utf-8")
    print("Warning: SENTINEL_KEY not set, using a random key for this session.")
    return os.urandom(32)


##### HELPER FUNCTIONS 

def ask_hosts():
    """Ask for hosts until the user types a valid specification."""
    while True:
        text = input("Host, IP or CIDR range: ")
        try:
            return portscan.expand_targets(text)
        except ValueError as error:
            print(error)


def ask_ports():
    """Ask for ports until the user types a valid specification."""
    while True:
        text = input("Ports (e.g 22, 80, 443 or 1-65535): ")
        try:
            return portscan.parse_ports(text)
        except ValueError as error:
            print(error)


def ask_timeout():
    """Ask for a timeout in seconds until the user types a valid specification."""
    while True:
        text = input(f"Timeout in seconds (e.g. {DEFAULT_TIMEOUT}): ")
        try:
            value = float(text)
            if not (0 < value <= MAX_TIMEOUT):
                raise ValueError(f"Invalid Timeout: {value}")
            return value
        except ValueError as error:
            print(error)


def ask_baseline():
    """Ask for the baseline file until the user types a valid file""" 
    while True:
        path = input("Baseline file (JSON): ")
        try:
            return portscan.load_baseline(path)
        except (ValueError, OSError) as error:
            print(error)


def save_results(records, tool, state):
    """Save records to the reports folder and show where."""
    if state["pseudo"]:
        records = utils.pseudonymize_records(records, state["key"])
    path = utils.save_report(records, tool, "json")
    print(f"Report saved to {path}")


##### END HELPER FUNCTIONS 


def do_scan(state):
    hosts = ask_hosts()
    ports = ask_ports()
    timeout = ask_timeout()
    print(f"Scanning {len(hosts)} host(s) x {len(ports)} port(s)...")
    results = portscan.scan(hosts, ports, timeout)
    for item in results:
        if item["state"] == "open":
            print(f"  {item['host']}:{item['port']} open  {item['banner'][:60]}")
    print(f"{sum(r['state'] == 'open' for r in results)} open port(s).")
    save_results(results, "portscan_scan", state)


def do_audit(state):
    baseline = ask_baseline()
    ports = ask_ports()
    results = portscan.scan(list(baseline), ports, DEFAULT_TIMEOUT)
    report = portscan.compare_baseline(results, baseline)
    records = []
    for host, diff in report.items():
        status = "OK" if not diff["unexpected_open"] and not diff["expected_but_closed"] else "DEVIATION"
        print(f"  {host}: {status} {diff}")
        records.append({
            "host": host,
            "status": status,
            "unexpected_open": diff["unexpected_open"],
            "expected_but_closed": diff["expected_but_closed"],
        })
    save_results(records, "portscan_baseline", state)


def do_tls(state):
    host = input("Host: ")
    port = int(input("Port: "))
    cafile = input("Internal CA file (Enter for system CAs): ").strip() or None
    checks = tlsaudit.audit(host, port, cafile)
    for check in checks:
        print(f"  [{check['status']:<12}] {check['check']:<20} {check['detail']}")
    # TODO: save the report


def do_ssh(state):
    events = logwatch.parse_auth_log(input("Authentication log: "))
    threshold = int(input("Alert when failures are more than: "))
    alerts = logwatch.detect_bruteforce(events, threshold, 60)
    print(f"{len(events)} failed login(s); {len(alerts)} source(s) above the threshold.")
    for alert in alerts:
        print(f"  {alert['ip']}: {alert['attempts']} attempts between {alert['first']} and {alert['last']}")
    # TODO: save the report


def do_eve(state):
    stats = logwatch.eve_stats(logwatch.parse_eve(input("Suricata eve.json: ")))
    for ip, count in sorted(stats["by_src_ip"].items(), key=lambda kv: -kv[1]):
        print(f"  {ip:<40} {count}")
    for sig, count in sorted(stats["by_signature"].items(), key=lambda kv: -kv[1]):
        print(f"  {sig[:60]:<60} {count}")
    # TODO: save the report


def do_baseline(state):
    paths = input("Files/folders to monitor (separate with ';'): ").split(";")
    baseline = fim.create_baseline(paths)
    fim.save_baseline(baseline, FIM_BASELINE)
    print(f"Baseline with {len(baseline)} file(s) saved to {FIM_BASELINE}.")


def do_check(state):
    baseline = fim.load_baseline(FIM_BASELINE)
    paths = input("Paths to check (separate with ';'): ").split(";")
    changes = fim.compare(baseline, fim.create_baseline(paths))
    count = fim.write_detections(changes, FIM_LOG)
    for kind in ("new", "removed", "modified"):
        for path in changes[kind]:
            print(f"  {kind.upper():<9} {path}")
    print(f"{count} change(s) written to {FIM_LOG}.")
    # TODO: save the report


def do_manifest(state):
    paths = input("Evidence files/folders (separate with ';'): ").split(";")
    analyst = input("Analyst name: ")
    manifest = fim.evidence_manifest(paths, analyst)
    for entry in manifest:
        print(f"  {entry['sha256']}  {entry['file']}")
    # TODO: save the report


def main():
    """Show the menu until the user chooses 0."""
    state = {"pseudo": False, "key": get_key()}
    actions = {"1": do_scan, "2": do_audit, "3": do_tls, "4": do_ssh, "5": do_eve,
               "6": do_baseline, "7": do_check, "8": do_manifest}
    while True:
        print(MENU.format(state="ON" if state["pseudo"] else "OFF"))
        try:
            choice = input("Option: ").strip()
            match choice:
                case "0":
                    print("Bye.")
                    break
                case "9":
                    state["pseudo"] = not state["pseudo"]
                case _ if choice in actions:
                    try:
                        actions[choice](state)
                    except NotImplementedError:
                        print("This function is not implemented yet.")
                case _:
                    print("Invalid option.")
        except KeyboardInterrupt:
            print("\nUser cancelled.")
        except EOFError:
            print("\nInput Closed. Bye")
            break
        except (OSError, ValueError) as error:
            print(error)
        


if __name__ == "__main__":
    main()
