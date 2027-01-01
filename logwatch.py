"""T3 - Log analyser: SSH authentication logs and Suricata eve.json."""

import json
import re
from datetime import datetime

FAILED_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)"
)
ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")
SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})")


def parse_timestamp(line, year):
    """Return the datetime at the start of a log line, or None.

    Two formats are accepted:
    - ISO 8601 (Ubuntu 24.04): '2026-12-11T14:03:21.123456+00:00 ...'
      (fractions of a second and time zone are ignored);
    - traditional syslog: 'Dec 11 14:03:21 ...' (uses the given year).
    """

    iso_match = ISO_RE.match(line) # .match only looks for the start of the line
    syslog_match = SYSLOG_RE.match(line)
    if iso_match:
        try:
            return datetime.strptime(iso_match.group(1), "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return None
    if syslog_match:
        new_syslog = f"{year} {syslog_match.group(1)}"
        try:
            return datetime.strptime(new_syslog, "%Y %b %d %H:%M:%S")
        except ValueError:
            return None

    return None


def parse_auth_line(line, year=None):
    """Parse one line of an SSH authentication log.

    Return {'timestamp': datetime, 'user': str, 'ip': str, 'port': int} for a
    failed login ('Failed password' or 'Failed publickey', including
    'invalid user'), or None for any other line (including malformed lines).
    year is used for syslog timestamps (defaults to the current year).
    """
    if year is None:
        year = datetime.now().year

    timestamp = parse_timestamp(line, year)
    failed_search = FAILED_RE.search(line)
    if timestamp is None or not failed_search:
        return None

    return {"timestamp": timestamp, "user": failed_search.group("user"), "ip": failed_search.group("ip"), "port": int(failed_search.group("port"))}


def parse_auth_log(path, year=None):
    """Read an authentication log and return the list of failed logins.

    Uses parse_auth_line for every line; other lines are ignored. Invalid
    UTF-8 bytes are replaced. Raise OSError if the file cannot be read.
    """
    events = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            event = parse_auth_line(line, year)
            if event is not None:
                events.append(event)

    return events


def detect_bruteforce(events, threshold=5, window=60):
    """Find sources with more than threshold failures within window seconds.

    For each IP, the busiest window is the largest number of failures whose
    first and last timestamps are at most window seconds apart. Return a list
    sorted by IP of {'ip', 'attempts', 'first', 'last'} for every IP whose
    busiest window has more than threshold failures ('first'/'last' are the
    timestamps of that window, as ISO text).
    """
    alerts = []
    ip_list = {}

    for event in events:
        ip = event["ip"]
        ip_list.setdefault(ip, []).append(event["timestamp"])

    for times in ip_list.values():
        times.sort()

    for ip in sorted(ip_list):
        times = ip_list[ip]
        best_count = 0
        best_first = None
        best_last = None
        first = 0

        for last in range(len(times)):
            while (times[last] - times[first]).total_seconds() > window:
                first += 1
            count = last - first + 1
            if count > best_count:
                best_count = count
                best_first = times[first]
                best_last = times[last]

        if best_count > threshold:
            alerts.append({"ip": ip, "attempts": best_count, "first": best_first.isoformat(), "last": best_last.isoformat()})

    return alerts


def parse_eve(path):
    """Read a Suricata eve.json file (one JSON object per line).

    Return the list of objects whose 'event_type' is 'alert'. Empty lines,
    malformed JSON and other event types are ignored.
    """
    alerts = []
    with open(path, "r", errors="replace", encoding="utf-8") as eve:
        for line in eve:
            line = line.strip()
            if not line:
                continue
            try:
                json_obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(json_obj, dict):
                if json_obj.get("event_type") == "alert":
                    alerts.append(json_obj)

    return alerts


def eve_stats(alerts):
    """Count alerts per source IP and per signature.

    Return {'by_src_ip': {ip: count}, 'by_signature': {signature: count}}.
    Alerts without src_ip or alert.signature are counted under 'unknown'.
    """
    by_src_ip = {}
    by_signature = {}

    for alert in alerts:
        src_ip = alert.get("src_ip", "unknown")

        alert_info = alert.get("alert")
        if isinstance(alert_info, dict):
            signature = alert.get("alert", {}).get("signature", "unknown")
        else:
            signature = "unknown"

        by_src_ip[src_ip] = by_src_ip.get(src_ip, 0) + 1
        by_signature[signature] = by_signature.get(signature, 0) + 1

    return {"by_src_ip": by_src_ip, "by_signature": by_signature}

