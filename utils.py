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
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False

    for network in INTERNAL_NETWORKS:
        if ip in network:
            return True

    return False


def pseudonymize_records(records, key):
    """Return a new list of dictionaries with personal data pseudonymised.

    - fields in USER_FIELDS are always replaced (prefix 'USR');
    - fields in IP_FIELDS are replaced (prefix 'IP') only when they hold an
      internal IP address;
    - all other fields are copied unchanged.
    The original list and dictionaries must not be modified.
    """
    result = []
    for entry in records:
        new_entry = dict(entry)
        for field, value in entry.items():
            if field in USER_FIELDS:
                new_entry[field] = pseudonymize(value, key, "USR")
            elif field in IP_FIELDS and is_internal_ip(value):
                new_entry[field] = pseudonymize(value, key, "IP")
        result.append(new_entry)
    return result



def report_filename(tool, fmt, now=None):
    """Return the report file name '<tool>_<YYYYmmdd_HHMMSS>.<fmt>'.

    now is a datetime (defaults to the current local time); fmt is 'json' or
    'csv'. Raise ValueError for any other format.
    """
    if fmt not in ("json", "csv"):
        raise ValueError(f"Format {fmt} is not valid")

    if now is None:
        now = datetime.now()

    now = now.strftime("%Y%m%d_%H%M%S")
    return f"{tool}_{now}.{fmt}"


def save_report(data, tool, fmt="json", reports_dir=REPORTS_DIR, now=None):
    """Save data to reports_dir and return the path of the file written.

    data is a list of dictionaries (or a dictionary for JSON). For CSV, data
    must be a non-empty list of dictionaries; the columns are the keys of the
    first dictionary. The folder is created if it does not exist. If a file
    with the same name already exists (two reports in the same second), add
    '_2', '_3', ... before the extension instead of overwriting it.
    """

    if fmt=="csv":
        if not isinstance(data, list):
            raise ValueError("Data must be a list")
        if not data:
            raise ValueError("Data is empty")

    os.makedirs(reports_dir, exist_ok=True)
    file_name = report_filename(tool, fmt, now)
    f_path = os.path.join(reports_dir, file_name)

    f_name, f_exten = os.path.splitext(file_name)

    counter = 2
    while os.path.exists(f_path):
        new_f_name = f"{f_name}_{counter}{f_exten}"
        f_path = os.path.join(reports_dir, new_f_name)
        counter += 1

    if fmt == "json":
        with open(f_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    elif fmt == "csv":
        safe_csv = protect_csv(data)
        with open(f_path, "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=(list(data[0].keys())))
            writer.writeheader()
            writer.writerows(safe_csv)

    return f_path


def protect_csv(data):
    """Protects the data inside the csv file against formula injection.

    Returns a copy of data (list of dictionaries) where text values starting with =, +, - or @ get a single quote
    to prevent formula injection in spreadsheets
    """

    safe_rows=[]
    for row in data:
        if not all(isinstance(row, dict) for row in data):
            raise ValueError(f"Row is not a dictionary: {row}")
        
        safe_row={}
        for key, value in row.items():
            if isinstance(value, str) and value.startswith(("=", "+", "-", "@")):
                safe_row[key] = "'" + value
            else:
                safe_row[key] = value
        safe_rows.append(safe_row)
    return safe_rows
    