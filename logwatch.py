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
    raise NotImplementedError("TODO: parse_timestamp")


def parse_auth_line(line, year=None):
    """Parse one line of an SSH authentication log.

    Return {'timestamp': datetime, 'user': str, 'ip': str, 'port': int} for a
    failed login ('Failed password' or 'Failed publickey', including
    'invalid user'), or None for any other line (including malformed lines).
    year is used for syslog timestamps (defaults to the current year).
    """
    raise NotImplementedError("TODO: parse_auth_line")


def parse_auth_log(path, year=None):
    """Read an authentication log and return the list of failed logins.

    Uses parse_auth_line for every line; other lines are ignored. Invalid
    UTF-8 bytes are replaced. Raise OSError if the file cannot be read.
    """
    raise NotImplementedError("TODO: parse_auth_log")


def detect_bruteforce(events, threshold=5, window=60):
    """Find sources with more than threshold failures within window seconds.

    For each IP, the busiest window is the largest number of failures whose
    first and last timestamps are at most window seconds apart. Return a list
    sorted by IP of {'ip', 'attempts', 'first', 'last'} for every IP whose
    busiest window has more than threshold failures ('first'/'last' are the
    timestamps of that window, as ISO text).
    """
    raise NotImplementedError("TODO: detect_bruteforce")


def parse_eve(path):
    """Read a Suricata eve.json file (one JSON object per line).

    Return the list of objects whose 'event_type' is 'alert'. Empty lines,
    malformed JSON and other event types are ignored.
    """
    raise NotImplementedError("TODO: parse_eve")


def eve_stats(alerts):
    """Count alerts per source IP and per signature.

    Return {'by_src_ip': {ip: count}, 'by_signature': {signature: count}}.
    Alerts without src_ip or alert.signature are counted under 'unknown'.
    """
    raise NotImplementedError("TODO: eve_stats")
