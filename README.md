# Sentinel Toolkit

Team: Luka Lupasciuc and Rafael Costa

Python security toolkit for Phase 2 of the CERBERUS Eagle project. It is intended for the
project's closed training lab only.

Current status: T1 (`portscan.py`) is implemented. The other modules are still in progress.

## 1. Purpose of each tool

| Module | Tool | Purpose | Status |
|---|---|---|---|
| `portscan.py` | T1 | TCP connect scan, banner grabbing, audit against a baseline | Implemented |
| `tlsaudit.py` | T2 | TLS versions, certificate checks, Server header | Not implemented |
| `logwatch.py` | T3 | SSH auth logs and Suricata `eve.json`, sliding-window brute-force detection | Not implemented |
| `fim.py` | T4 | SHA-256 file integrity baseline, change detection, evidence manifest | Not implemented |
| `utils.py` | - | Pseudonymisation (HMAC) and report saving | Not implemented |
| `sentinel.py` | - | Menu (the only module that uses `input()` and `print()`) | Starting version |

### T1 - Port scanner (`portscan.py`)

Finds open TCP ports, reads the banner a service sends, and compares the result with the list of
ports that should be open.

| Function | What it does |
|---|---|
| `normalized_port(text)` | Converts text to a port number between 1 and 65535 |
| `parse_ports(spec)` | Converts a port specification into a sorted list of unique ports |
| `is_valid_hostname(domain)` | Checks the length and the characters of a host name |
| `expand_targets(target)` | Converts an IP address, host name or CIDR range into a list of hosts |
| `grab_banner(sock, timeout)` | Reads up to `BANNER_SIZE` (1024) bytes from a connected socket and returns them as text |
| `scan_port(host, port, timeout=1.0)` | Tries one TCP connection and returns the result |
| `scan(targets, ports, timeout=1.0)` | Scans every port of every host, in the order given |
| `open_ports(results)` | Groups the open ports by host: `{host: [ports]}` |
| `load_baseline(path)` | Reads and validates a baseline JSON file |
| `compare_baseline(results, baseline)` | Lists the differences between a scan and the baseline |

**Input formats**

| Input | Accepted | Rejected with `ValueError` |
|---|---|---|
| Ports | `80`, `22,80,443`, `1-1024`, `20-25,80,8000-8010`; spaces are ignored | empty text, `0`, `65536`, `100-10`, `22,,80`, `abc` |
| Targets | one IPv4 or IPv6 address, one host name, or one CIDR range such as `10.0.0.0/30` | empty text, `10.0.0.5/24`, `999.1.1.1`, `a,b`, ranges with more than `MAX_HOSTS` (1024) addresses |

**Result format**

`scan_port` returns a dictionary and `scan` returns a list of them:

| Key | Type | Content |
|---|---|---|
| `host` | text | Host as given |
| `port` | integer | Port number |
| `state` | text | `open`, `closed`, `filtered` or `error` |
| `banner` | text | Text sent by the service; `""` if it sent nothing or the port is not open |

- `open`: the connection was accepted.
- `closed`: the connection was refused.
- `filtered`: there was no answer within the timeout.
- `error`: any other network error, for example an unknown host or an unreachable network.

**Baseline JSON**

An object that maps each host to the list of ports expected to be open:

```json
{
  "127.0.0.1": [8000, 8001]
}
```

See also `tests/fixtures/baseline_example.json`. Invalid JSON, or content that is not an object of
integer lists, raises `ValueError`. A file that cannot be opened raises `OSError`.

`compare_baseline` returns two sorted lists for each host in the baseline:

- `unexpected_open`: ports that are open but not in the baseline.
- `expected_but_closed`: ports in the baseline that were scanned and are not open.

### T2 - TLS and service auditor (`tlsaudit.py`)

TLS versions, certificate checks, Server header.

<!-- TODO: completar quando implementado -->

### T3 - Log analyser (`logwatch.py`)

SSH auth logs and Suricata `eve.json`, sliding-window brute-force detection.

<!-- TODO: completar quando implementado -->

### T4 - File integrity monitor (`fim.py`)

SHA-256 file integrity baseline, change detection, evidence manifest.

<!-- TODO: completar quando implementado -->

### Shared helpers (`utils.py`)

Pseudonymisation (HMAC) and report saving.

<!-- TODO: completar quando implementado -->

### Main program (`sentinel.py`)

Menu (the only module that uses `input()` and `print()`).

<!-- TODO: completar quando implementado -->

## 2. Requirements and installation

- Python 3.11 or later.
- No packages to install: the toolkit imports only the Python standard library.

<!-- TODO: Python versions and operating systems officially tested by the team -->

1. Copy or unzip the project and open a terminal in the `sentinel` folder.
2. Check the Python version:

   ```bash
   python3 --version      # Linux / macOS
   py --version           # Windows
   ```

3. Set the `SENTINEL_KEY` environment variable, replacing the example text with your own secret.
   Never write the real key in code, in this file or in Git.

   Linux / macOS:

   ```bash
   export SENTINEL_KEY="choose-a-long-secret"
   ```

   Windows (cmd):

   ```bat
   set SENTINEL_KEY=choose-a-long-secret
   ```

   Windows (PowerShell):

   ```powershell
   $env:SENTINEL_KEY = "choose-a-long-secret"
   ```

These commands set the key for the current terminal only. Without it, the program shows a warning
and uses a random key for the session. T1 does not use the key.

## 3. How to run

From the `sentinel` folder:

```bash
python3 sentinel.py      # Linux / macOS
py sentinel.py           # Windows
```

The options available today are:

| Option | Asks for | Shows |
|---|---|---|
| 1 - Port scan | target, ports, timeout in seconds | open ports and the first 60 characters of each banner |
| 2 - Port audit against baseline | baseline file, ports | `OK` or `DEVIATION` for each host in the baseline |
| 0 - Exit | - | - |

Option 2 always uses a timeout of 1 second.

T1 can also be used from Python, as shown in the next section.

## 4. Example output

All the output below comes from real runs on Windows against `127.0.0.1`.

First, start a local test server in another terminal, in a folder without private files. The
`--bind` option keeps it unreachable from other computers:

```bash
python3 -m http.server 8000 --bind 127.0.0.1      # Linux / macOS
py -m http.server 8000 --bind 127.0.0.1           # Windows
```

### Menu option 1: port scan

Input: target `127.0.0.1`, ports `8000-8001`, timeout `3`.

```text
Scanning 1 host(s) x 2 port(s)...
  127.0.0.1:8000 open  
1 open port(s).
```

There is no banner because an HTTP server waits for a request before it sends anything.

### Menu option 2: audit against a baseline

Input: ports `8000-8001` and a baseline file with this content:

```json
{"127.0.0.1": [8001]}
```

```text
  127.0.0.1: DEVIATION {'unexpected_open': [8000], 'expected_but_closed': [8001]}
```

### From Python, with a service that sends a banner

This script uses the small banner server from `tests/helpers.py`. Run it from the `sentinel` folder:

```python
import sys

sys.path[:0] = [".", "tests"]
import helpers
import portscan

server = helpers.BannerServer(b"220 test-banner ready\r\n")
print(portscan.scan_port("127.0.0.1", server.port, 1.0))
server.close()

for result in portscan.scan(["127.0.0.1"], portscan.parse_ports("8000-8001"), 3.0):
    print(result)
```

```text
{'host': '127.0.0.1', 'port': 35141, 'state': 'open', 'banner': '220 test-banner ready'}
{'host': '127.0.0.1', 'port': 8000, 'state': 'open', 'banner': ''}
{'host': '127.0.0.1', 'port': 8001, 'state': 'closed', 'banner': ''}
```

The first port number is chosen by the system and changes in every run.

## 5. How to run the tests

Run every command from the `sentinel` folder. On Windows, use `py` instead of `python3`.

All acceptance tests, and the team's own tests:

```bash
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s my_tests -v
```

To run a single module or class from `tests/`, first add that folder to `PYTHONPATH`. Without it,
Python fails with `No module named 'helpers'`.

Linux / macOS:

```bash
export PYTHONPATH=tests
python3 -m unittest tests.test_portscan -v
python3 -m unittest tests.test_portscan.TestParsePorts -v
```

Windows (PowerShell):

```powershell
$env:PYTHONPATH = "tests"
py -m unittest tests.test_portscan -v
py -m unittest tests.test_portscan.TestParsePorts -v
```

On Windows cmd, use `set PYTHONPATH=tests`.

The tests of T2, T3, T4 and `utils.py` currently fail with `NotImplementedError`. On Windows, two T1
tests (`test_closed` and `test_scan_order`) also fail, for the reason explained in the next section.
Both pass on Linux and macOS.

## 6. Known limitations

These limitations refer to T1 and to the menu options that use it.

**Authorised use only**

- Use the scanner only on systems inside the project lab. Scanning third-party systems without
  authorisation may be a criminal offence (Lei n.º 109/2009). The program does not check whether a
  target belongs to the lab.

**Scan results**

- **Closed ports on Windows:** a connection to a closed local port is refused only after about 2
  seconds (measured: 2.02 s). With a shorter timeout the port appears as `filtered` instead of
  `closed`. This is why `test_closed` and `test_scan_order` fail on Windows; the team confirmed that
  both pass on Linux and macOS. Use a timeout of 3 seconds or more to tell the two states apart;
  menu option 2 cannot do this, because its timeout is fixed at 1 second.
- **TCP connect only:** there is no UDP scan and no SYN scan.
- **Sequential scan:** ports are tested one at a time. Large scans of hosts that do not answer take
  about hosts x ports x timeout.
- **Timeout per step:** the timeout applies to each address of a host name and again to the banner. An
  open port that sends nothing takes one extra timeout. Name resolution is not limited by the timeout.
- **`expected_but_closed` means "not open":** it also includes ports that are `filtered` or `error`.
- **Ports not scanned are not reported:** a baseline port outside the scanned list is ignored.

**Targets and host names**

- **One target at a time:** lists such as `a,b` are rejected. Ranges such as `10.0.0.1-5` are not
  expanded: that text is accepted as a host name.
- **Range size:** a CIDR range can have at most 1024 addresses (`MAX_HOSTS`), so `/22` is the largest
  IPv4 range. The limit applies to each range, not to the total number of connections.
- **Strict CIDR:** a range with host bits set, such as `10.0.0.5/24`, is rejected. Use `10.0.0.0/24`.
- **Host names:** only ASCII letters, digits, `-`, `_` and dots are accepted. `_` is allowed although it
  is not valid in standard host names. A name whose last part is a number is rejected, which includes
  badly written addresses such as `999.1.1.1`.
- **DNS:** `expand_targets` returns a host name as it was written, without resolving it. The system
  resolves it when connecting, and the result does not show which IP address was used.

**Baseline file**

- `true` and `false` are rejected with `ValueError`, although Python treats booleans as integers.
- Port numbers are not checked against 1-65535, and host names are not validated. A malformed name
  such as `a..b` is accepted by `load_baseline` but raises an exception during the scan.
- If a host appears twice in the file, only the last entry is used.

**Banners**

- Banners are not trustworthy: a service can send any text, so they do not prove its name or version.
- Only one read of up to 1024 bytes is made, so a banner can be incomplete. Invalid UTF-8 bytes are
  replaced.
- Control characters inside a banner are not removed, and the menu prints them to the terminal.
- Services that wait for the client to speak first, such as HTTP, appear without a banner.

**Input checks and reports**

- The timeout is not validated: `0` gives `error` for every port and a negative value raises
  `ValueError`.
- The menu does not validate input yet: an invalid value ends the program with a traceback.
- Results are shown on screen only; reports are not saved yet.
