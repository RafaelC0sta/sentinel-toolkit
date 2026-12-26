"""Shared helpers for the Sentinel Toolkit: pseudonymisation and report saving."""

import csv
import hashlib
import hmac
import ipaddress
import json
import os
from datetime import datetime

REPORTS_DIR = "reports"
USER_FIELDS = ("user",)
IP_FIELDS = ("ip", "host", "src_ip", "dest_ip")


def pseudonymize(value, key, prefix):
    """Return a stable pseudonym for value, e.g. 'USR_3fa2c1d9'.

    The pseudonym is the first 8 hex characters of HMAC-SHA256(key, value),
    preceded by prefix and an underscore. The same value and key always give
    the same pseudonym; without the key the original value cannot be recovered.
    """
    value = str(value).encode("utf-8")
    digested_value = hmac.new(key, value, hashlib.sha256).hexdigest()

    return f"{prefix}_{digested_value[:8]}"


INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",   # RFC 1918
    "127.0.0.0/8", "169.254.0.0/16",                     # loopback, link-local
    "::1/128", "fc00::/7", "fe80::/10",                  # IPv6 loopback, ULA, link-local
)]


def is_internal_ip(value):
    """Return True if value is an IP address inside INTERNAL_NETWORKS.

    Return False for any other address and for text that is not an IP address.
    """
    raise NotImplementedError("TODO: is_internal_ip")


def pseudonymize_records(records, key):
    """Return a new list of dictionaries with personal data pseudonymised.

    - fields in USER_FIELDS are always replaced (prefix 'USR');
    - fields in IP_FIELDS are replaced (prefix 'IP') only when they hold an
      internal IP address;
    - all other fields are copied unchanged.
    The original list and dictionaries must not be modified.
    """
    raise NotImplementedError("TODO: pseudonymize_records")


def report_filename(tool, fmt, now=None):
    """Return the report file name '<tool>_<YYYYmmdd_HHMMSS>.<fmt>'.

    now is a datetime (defaults to the current local time); fmt is 'json' or
    'csv'. Raise ValueError for any other format.
    """
    raise NotImplementedError("TODO: report_filename")


def save_report(data, tool, fmt="json", reports_dir=REPORTS_DIR, now=None):
    """Save data to reports_dir and return the path of the file written.

    data is a list of dictionaries (or a dictionary for JSON). For CSV, data
    must be a non-empty list of dictionaries; the columns are the keys of the
    first dictionary. The folder is created if it does not exist. If a file
    with the same name already exists (two reports in the same second), add
    '_2', '_3', ... before the extension instead of overwriting it.
    """
    raise NotImplementedError("TODO: save_report")
