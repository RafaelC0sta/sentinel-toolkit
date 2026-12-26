"""T1 - Port scanner: TCP connect scan, banner grabbing and baseline audit."""

import ipaddress
import json
import socket

MAX_HOSTS = 1024
BANNER_SIZE = 1024

MAX_HOSTNAME_LENGTH = 253
MAX_LABEL_LENGTH = 63


def normalized_port(text):
    """
    Convert text to a port number.
    Raise ValueError if the text is not made only of digits or the number is outside 1-65535
    """
    if not (text.isascii() and text.isdigit()):
        raise ValueError(f"Invalid Port: {text}")
    port = int(text)
    if port < 1 or port > 65535:
        raise ValueError(f"Port outside the valid range: {port}")
    return port


def parse_ports(spec):
    """Convert a port specification into a sorted list of unique ports.

    Accepts single ports and ranges separated by commas, for example
    '22,80,443' or '1-1024' or '20-25,80,8000-8010'. Spaces are ignored.
    Raise ValueError if the text is empty, malformed, if a port is outside
    1-65535 or if a range is reversed (e.g. '100-10').
    """

    parsed_ports = set()

    if spec is None:
        raise ValueError(f"Invalid Port: {spec}")

    spec = spec.strip()

    if spec == "":
        raise ValueError("Empty Port is Invalid")

    spec = spec.replace(" ", "")
    parts = spec.split(",") # split by comma first, so each piece is a single port or a range

    for piece in parts:
        if "-" in piece:
            port_range = piece.split("-")
            if len(port_range) != 2:
                raise ValueError(f"Invalid Port Range Format: {port_range}")

            first_port = normalized_port(port_range[0])
            last_port = normalized_port(port_range[-1])

            if first_port > last_port:
                raise ValueError(f"Invalid Port Order: {port_range}")

            for port in range(first_port, last_port+1):
                parsed_ports.add(port)
        else:
            parsed_ports.add(normalized_port(piece))
    return sorted(parsed_ports)


def is_valid_hostname(domain):
    if not domain or len(domain) > MAX_HOSTNAME_LENGTH:
        return False

    labels = domain.split(".")
    for label in labels:
        if not label or len(label) > MAX_LABEL_LENGTH:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        for char in label:
            if not (char.isascii() and (char.isalnum() or char in "-_")):
                return False

    if labels[-1].isdigit():
        return False

    return True


def expand_targets(target):
    """Convert a target into a list of hosts to scan.

    - a CIDR range ('10.0.0.0/30') gives its usable host addresses
      ('10.0.0.1', '10.0.0.2'); a /32 (or /128) gives the single address;
    - a single IP address or a host name is returned as a one-element list.
    Raise ValueError if the range has more than MAX_HOSTS hosts or if the
    target is empty.
    """

    target_list = []

    if target is None:
        raise ValueError("Invalid Address")

    target = target.strip()

    if target == "":
        raise ValueError("Empty Address Is Invalid")

    if "/" in target:
        try:
            network = ipaddress.ip_network(target)
        except ValueError:
            raise ValueError(f"Invalid network: {target}")

        if network.num_addresses > MAX_HOSTS:
            raise ValueError(f"Network too large: {network.num_addresses} addresses (limit: {MAX_HOSTS})")

        for host in network.hosts():
            target_list.append(str(host))
    else:
        try:
            ipaddress.ip_address(target)
        except ValueError:
            if not is_valid_hostname(target):
                raise ValueError(f"Not an IP address or a valid host name: {target}")

        target_list.append(target)

    return target_list


def grab_banner(sock, timeout):
    """Read up to BANNER_SIZE bytes from a connected socket.

    Return the text decoded as UTF-8 (invalid bytes replaced) without leading
    or trailing whitespace, or '' if the service sends nothing within timeout.
    """

    sock.settimeout(timeout)
    try:
        data = sock.recv(BANNER_SIZE)
    except OSError:
        return ""

    return data.decode("utf-8", errors="replace").strip()


def scan_port(host, port, timeout=1.0):
    """Try a TCP connection to host:port and return the result as a dictionary.

    Keys: 'host', 'port', 'state' and 'banner'. state is:
    - 'open' if the connection is accepted (banner is read with grab_banner);
    - 'closed' if the connection is refused;
    - 'filtered' if there is no answer within timeout;
    - 'error' for any other network error (unknown host, unreachable network).
    banner is '' unless the port is open.
    Use socket.create_connection((host, port), timeout) to connect.
    """

    state=""
    banner=""
    try:
        with socket.create_connection((host, port), timeout) as sock:
            state="open"
            banner = grab_banner(sock, timeout)
    except ConnectionRefusedError:
        state="closed"
    except TimeoutError:
        state="filtered"
    except OSError:
        state="error"

    return {"host": host, "port": port, "state": state, "banner": banner}



def scan(targets, ports, timeout=1.0):
    """Scan every port of every host and return the list of results.

    targets is a list of hosts (see expand_targets) and ports a list of
    integers. The results keep the order host by host, port by port.
    """

    results = []

    for host in targets:
        for port in ports:
            results.append(scan_port(host, port, timeout))

    return results



def open_ports(results):
    """Return {host: [open ports, sorted]} for the hosts that have open ports."""

    result = {}

    for entry in results:
        host = entry["host"]
        if entry["state"] == "open":
            result.setdefault(host, set()).add(entry["port"])

    return {host: sorted(ports) for host, ports in result.items()}


def load_baseline(path):
    """Read a baseline JSON file {"host": [expected open ports]} and return it.

    Raise ValueError if the content is not a dictionary of lists of integers.
    """

    try:
        with open(path, "r", encoding="utf-8") as baseline_file:
            data = json.load(baseline_file)
    except ValueError:
        raise ValueError("Invalid JSON in the file")

    if not isinstance(data, dict):
        raise ValueError("Data is not a dictionary")

    for (host, ports) in data.items():
        if not isinstance(ports, list):
            raise ValueError(f"Ports of {host} are not in a list")

        for port in ports:
            if isinstance(port, bool) or not isinstance(port, int):
                raise ValueError(f"Invalid port for {host}: {port}")

    return data


def compare_baseline(results, baseline):
    """Compare a scan with the expected baseline.

    Only the hosts present in the baseline are evaluated, and only the ports
    that were actually scanned for that host count. Return
    {host: {'unexpected_open': [...], 'expected_but_closed': [...]}} with
    sorted lists, including hosts without differences (both lists empty).
    """

    open_p = open_ports(results)
    tested = {}

    for entry in results:
        tested.setdefault(entry["host"], set()).add(entry["port"])

    report = {}
    for host, expected_list in baseline.items():
        expected = set(expected_list)
        open_set = set(open_p.get(host, []))
        tested_set = tested.get(host, set())

        report[host] = {
            "unexpected_open": sorted(open_set-expected),
            "expected_but_closed": sorted((expected & tested_set) - open_set)
        }

    return report

