# Sentinel Toolkit

Team: Luka Lupasciuc and Rafael Costa

Sentinel is a small Python security toolkit with a text menu. We built it for Phase 2 of the CERBERUS
Eagle project, and it is meant for the students and trainers who work in that lab.

**Use it only inside the project lab or against `127.0.0.1`.** Scanning other people's systems without
authorisation may be a crime (Lei n.º 109/2009). The program does not check whether a target belongs to
the lab.

## 1. Requirements and installation

- Python 3.11 or later.
- No packages to install, we only use the standard library.
- The `SENTINEL_KEY` environment variable, used to create the pseudonyms.

Copy the project, open a terminal in the `sentinel` folder and set the key with your own secret.
Never write the real key in code, in this file or in Git.

PowerShell:

```powershell
$env:SENTINEL_KEY = "choose-a-long-secret"
```

Bash:

```bash
export SENTINEL_KEY="choose-a-long-secret"
```

This only lasts until the terminal is closed.

## 2. How to run

```powershell
py sentinel.py
```

On Linux and macOS, use `python3` instead of `py` here and in the other commands.

| Option | What it does |
|---|---|
| 1 | Port scan: asks for target, ports and timeout |
| 2 | Port audit: asks for a baseline file and ports |
| 3 | TLS audit |
| 4 | SSH brute-force analysis: asks for a log file, threshold and window |
| 5 | Suricata statistics: asks for an `eve.json` file |
| 6 to 8 | File integrity |
| 9 | Turns pseudonymisation on or off in the saved reports |
| 0 | Exit |

Options 1, 2, 4 and 5 save JSON reports in `reports/`.

## 3. Tools

### T1 - Port scanner (`portscan.py`)

Tries a TCP connection to each port, reads the banner if the service sends one, and compares the open
ports with a baseline.

| Function | What it does |
|---|---|
| `normalized_port` | Converts text to a port number and validates it |
| `parse_ports` | Converts `22,80,8000-8010` into a sorted list of ports |
| `is_valid_hostname` | Checks the length and characters of a host name |
| `expand_targets` | Converts an IP address, host name or CIDR range into a list of hosts |
| `grab_banner` | Reads up to 1024 bytes from an open connection |
| `scan_port` | Tests one port |
| `scan` | Tests every port of every host, in order |
| `open_ports` | Groups the open ports by host |
| `load_baseline` | Reads and checks the baseline file |
| `compare_baseline` | Lists the differences between a scan and the baseline |

Each result has `host`, `port`, `state` and `banner`. The state is one of these:

| State | Meaning |
|---|---|
| `open` | The connection was accepted |
| `closed` | The connection was refused |
| `filtered` | No answer within the timeout |
| `error` | Any other network error, such as an unknown host |

The baseline is a JSON file with the ports that should be open on each host:

```json
{"127.0.0.1": [8001]}
```

The audit returns two lists per host: `unexpected_open` (open but not in the baseline) and
`expected_but_closed` (in the baseline, tested, and not open).

### T2 - TLS and service auditor (`tlsaudit.py`)

-

### T3 - Log analyser (`logwatch.py`)

Reads SSH authentication logs and looks for brute-force attempts. It also reads Suricata alerts from
`eve.json` and counts them. The results are saved as JSON reports in `reports/`.

| Function | What it does |
|---|---|
| `parse_timestamp` | Reads the date at the start of a log line |
| `parse_auth_line` | Extracts date, user, IP and port from a failed login line |
| `parse_auth_log` | Reads a log file and returns the failed logins |
| `detect_bruteforce` | Finds the IPs with more failures than the threshold inside the window |
| `parse_eve` | Reads `eve.json` and keeps only the alerts |
| `eve_stats` | Counts the alerts by source IP and by signature |

**Option 4** asks for the log file, the threshold (`Alert when failures are more than`) and the time window
in seconds. Both numbers must be whole and above 0. It shows each source above the threshold, with its IP,
number of attempts and first and last timestamp.

**Option 5** asks for `eve.json` and shows the alert counts by source IP and by signature.

Two log formats are accepted:

- traditional syslog, such as `Dec 11 14:03:21 ...`;
- ISO 8601, such as `2026-12-11T14:03:21+00:00 ...`.

Only `Failed password` and `Failed publickey` lines count, including `invalid user`. IPv4 and IPv6 both
work.

| Report | Fields |
|---|---|
| `ssh_log` | `ip`, `attempts`, `first`, `last` |
| `eve_src_ip` | `src_ip`, `count` |
| `eve_signature` | `signature`, `count` |

The file names are `<tool>_<YYYYMMDD_HHMMSS>.json`, where `<tool>` is the name in the table.

### T4 - File integrity monitor (`fim.py`)

-

### Shared helpers (`utils.py`)

`pseudonymize_records` replaces user names and internal IP addresses with pseudonyms, without changing
the original records. `save_report` writes a JSON or CSV file and returns its path. The menu only uses
JSON.

### Main program (`sentinel.py`)

Shows the menu, asks for the input, calls the modules and saves the reports. It is the only file that
uses `input()` and `print()`.

## 4. Example output

We ran these on Windows against `127.0.0.1`, with a test web server in another terminal. Start it in an
empty folder:

```powershell
py -m http.server 8000 --bind 127.0.0.1
```

**Option 1**, with target `127.0.0.1`, ports `8000-8001` and timeout `3`:

```text
Scanning 1 host(s) x 2 port(s)...
  127.0.0.1:8000 open
1 open port(s).
Report saved to reports\portscan_scan_20261230_105946.json
```

The banner is empty because an HTTP server waits for the client to speak first. The saved report:

```json
[
  {
    "host": "127.0.0.1",
    "port": 8000,
    "state": "open",
    "banner": ""
  },
  {
    "host": "127.0.0.1",
    "port": 8001,
    "state": "closed",
    "banner": ""
  }
]
```

**Option 2**, with the baseline from section 3 and ports `8000-8001`:

```text
  127.0.0.1: DEVIATION {'unexpected_open': [8000], 'expected_but_closed': [8001]}
Report saved to reports\portscan_baseline_20261230_105948.json
```

**Option 1 with pseudonymisation on**, port `8000` only. The screen still shows the IP address, but the
report does not:

```json
[
  {
    "host": "IP_fa780fbe",
    "port": 8000,
    "state": "open",
    "banner": ""
  }
]
```

**Option 4**, with `tests/fixtures/auth.log`, threshold `5` and window `60`:

```text
29 failed login(s); 2 source(s) above the threshold.
  192.0.2.44: 6 attempts between 2027-12-11T14:30:00 and 2027-12-11T14:31:00
  203.0.113.50: 8 attempts between 2027-12-11T14:00:00 and 2027-12-11T14:00:28
Report saved to reports\ssh_log_20270101_172859.json
```

The year is 2027 because the file uses syslog dates and we ran it in 2027 (see section 6).

**Option 5**, with `tests/fixtures/eve.json`:

```text
  203.0.113.50                             5
  10.0.0.99                                2
  ET SCAN Potential SSH Scan                                   3
  SENTINEL Possible SSH brute-force                            2
  ET SCAN Suspicious inbound to mySQL port 3306                1
  unknown                                                      1
Report saved to reports\eve_src_ip_20270101_172859.json
Report saved to reports\eve_signature_20270101_172859.json
```

## 5. How to run the tests

From the `sentinel` folder:

```powershell
py -m unittest discover -s tests -v
py -m unittest discover -s my_tests -v
```

`tests/` has the acceptance tests we were given and `my_tests/` has ours. If you run a single module and
Python says `No module named 'helpers'`, set `PYTHONPATH` first:

```powershell
$env:PYTHONPATH="tests"
py -m unittest tests.test_portscan -v
```

The T3 tests (`tests/test_logwatch.py`) pass, like the `utils.py` tests and the T1 tests. For now, the T2
and T4 tests fail with `NotImplementedError`. On Windows, `test_closed` and `test_scan_order` (T1) may also
fail, because localhost takes about 2 seconds to refuse a connection (see section 7).

## 6. Decisions we made

**`portscan.py`**

- **Ports:** only ASCII digits. `80-80` is valid, `100-10` is not. Spaces are ignored. We check that each
  port is between 1 and 65535 before expanding a range.
- **CIDR ranges:** strict, so `10.0.0.5/24` is an error. The limit is 1024 addresses (`MAX_HOSTS`), checked
  before expanding: `/22` passes, `/21` does not. A `/31` gives both addresses; a `/32` or `/128` gives one.
- **Host names:** letters, digits, `-` and `_`, up to 63 characters per part and 253 in total. A part cannot
  start or end with `-`. The last part cannot be only digits, which is how we reject `999.1.1.1`. We accept
  `_` even though it is not standard in host names.
- **Baseline:** `true` is rejected, because Python would treat it as the number 1. Invalid JSON or a wrong
  format gives `ValueError`. A missing file, a folder or a file without permission gives `OSError`.
- **Comparison:** only hosts in the baseline and ports we really tested count. `closed`, `filtered` and
  `error` all mean "not open".
- **States:** only a refused connection is `closed`. A connection reset is `error`.

**`logwatch.py`**

- **Year:** syslog dates have no year, so we use the current one. A December log read in January gets the
  new year, which is one year too late.
- **Skipped lines:** lines that are not a failed login, have an invalid date or are broken JSON are ignored.
  A file that is missing or cannot be read is an error.
- **Threshold and window:** the alert needs more than N failures inside the window. The window is inclusive:
  a difference exactly equal to it counts. We report the busiest window of each IP, or the first one if
  there is a tie.
- **Validation:** `detect_bruteforce` does not check `threshold` or `window`, `sentinel.py` does. The window
  must be above 0; with a negative one the function raises `IndexError`.
- **Wrong type:** `parse_auth_line` raises `TypeError` if the line is not text. Lines always come from a file.
- **Unknown:** an alert with no `src_ip` or no signature, or where `alert` is not an object, counts as
  `unknown`.
- **Reports:** the SSH and Suricata reports are only saved if there are alerts.
- **Pseudonymisation:** with option 9 on, only internal IPs in `ip`, `src_ip`, `host` and `dest_ip` are
  replaced. Public IPs and signatures stay the same. Only the saved file changes, not the screen.

**`utils.py`**

- **Pseudonyms:** the first 8 hex characters of an HMAC-SHA256, with the prefix `USR_` or `IP_`. We convert
  the value with `str()` first, so values that are not text do not crash it.
- **What is replaced:** `user` always, IP fields only when the address is internal. Public addresses and
  host names stay the same.
- **File names:** `<tool>_<YYYYMMDD_HHMMSS>.<json|csv>`. We never overwrite a report, we add `_2`, `_3` and
  so on.
- **CSV:** we check that the data is a list of dictionaries before creating anything. Text that starts with
  `=`, `+`, `-` or `@` gets a `'` in front, so a spreadsheet does not run it as a formula. Numbers are not
  changed. A row with keys that the first row does not have gives `ValueError` (this comes from
  `DictWriter`), and by then the file already exists, incomplete.

**`sentinel.py`**

- **Input:** in options 1 and 2, each question repeats until the answer is valid. The timeout must be above
  0 and at most 30 seconds (`MAX_TIMEOUT`); `nan` and `inf` are rejected.
- **Reports:** option 1 saves every result, not only the open ports. Option 2 saves the host, the status
  (`OK` or `DEVIATION`) and the two lists, and always uses a timeout of 1 second (`DEFAULT_TIMEOUT`).
- **Key:** it is never printed. Without `SENTINEL_KEY` we use a random key, so the pseudonyms change in
  every session.
- **Errors:** Ctrl+C goes back to the menu and end of input (EOF) exits. `OSError` and `ValueError` show
  their message instead of a traceback.

## 7. Known limitations

- **Closed ports on Windows:** the refusal only arrives after about 2 seconds (we measured 2.04 s). With a
  shorter timeout, `scan_port` returns `filtered`. This is why `test_closed` and `test_scan_order` in
  `tests/test_portscan.py` fail on Windows. The code is right and they should pass on Linux or WSL. Option 2
  has the same problem, because its timeout is 1 second.
- **TCP connect only:** no UDP or SYN scan.
- **No concurrent scans:** ports are tested one at a time, so large scans are slow.
- **No DNS step:** `expand_targets` does not resolve names. The system does it when connecting, and the
  report does not show which address was used.
- **Baseline hosts are not validated:** option 2 connects to whatever is in the file.
- **Baseline ports are not checked against 1-65535:** `load_baseline` only requires integers.
- **Banners are not trustworthy:** the text comes from the target, which can send anything.
- **Error messages can show local paths:** the menu prints the exception text as it is.
- **Syslog year:** the current year is assumed (see section 6).
- **One log at a time:** each run reads one file, line by line. Brute force spread over several IPs is not
  detected.
- **Screen output is not trustworthy:** signatures and IPs come from the file.
- **T2 (`tlsaudit.py`) and T4 (`fim.py`) were not implemented by us:** options 3, 6, 7 and 8 depend on our
  colleagues (TODO).
