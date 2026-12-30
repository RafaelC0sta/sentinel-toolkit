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
| 3 to 8 | T2, T3 and T4 (not implemented yet) |
| 9 | Turns pseudonymisation on or off in the saved reports |
| 0 | Exit |

Options 1 and 2 save a JSON report in `reports/`.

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

TODO (colega)

### T3 - Log analyser (`logwatch.py`)

TODO (colega)

### T4 - File integrity monitor (`fim.py`)

TODO (colega)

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

For now, the T2, T3 and T4 tests fail with `NotImplementedError`. On Windows, `test_closed` and
`test_scan_order` also fail (see section 7).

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
- **T2, T3 and T4 are not finished:** they depend on our colleagues.
