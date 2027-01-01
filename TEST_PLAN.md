# Test plan - Sentinel Toolkit (T1 port scanner, T3 log analyser, utils.py, sentinel.py)

## 1. How to use this plan

- **Unit** rows are automated (T3 rows are in `my_tests/test_my_logwatch.py` and the trainer's `tests/test_logwatch.py`): run them and copy what happened into "Obtained result".
  - Acceptance tests (trainer): `py -m unittest discover -s tests -v`
  - Own tests: `py -m unittest discover -s my_tests -v`
- **Manual** rows are run by hand in `py sentinel.py`, or in the Python console.
- "Status": write `OK` if obtained = expected, `FAIL` otherwise (and explain it in section 5).
- Write the *real* output in "Obtained result". Do not copy the expected result.
- Only use `127.0.0.1` or the project lab (Lei n.º 109/2009).

**Environment used for the run** (fill in before running):

| Item | Value |
|---|---|
| Date | 2027-01-01 |
| Operating system | Windows 11 Pro (10.0.26300.10253) |
| Python version | 3.15.3 |
| SENTINEL_KEY set? | no |

## 2. T1 - portscan.py

### 2.1 parse_ports

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| P01 | Single port | `"80"` | `[80]` | Unit | `[80]`, ok | OK |
| P02 | Several ports | `"22,80,443"` | `[22, 80, 443]` | Unit | `[22, 80, 443]`, ok | OK |
| P03 | Output is sorted and unique | `"443,22,22"` | `[22, 443]` | Unit | `"443,22,80"` sorted and `"22,22,22"` → `[22]`, ok | OK |
| P04 | Range | `"20-22"` | `[20, 21, 22]` | Unit | `"1-3"` → `[1, 2, 3]`, `"20-22, 80"` → `[20, 21, 22, 80]`, ok | OK |
| P05 | Range with equal ends is not reversed | `"80-80"` | `[80]` | Unit | `[80]`, ok | OK |
| P06 | Port overlapping a range | `"80,80,79-81"` | `[79, 80, 81]` | Unit | `[79, 80, 81]`, ok | OK |
| P07 | Spaces are ignored | `" 20 - 22 , 80 "` | `[20, 21, 22, 80]` | Unit | `"20 - 22 , 80"` → `[20, 21, 22, 80]`, `" 80 "` → `[80]`, ok | OK |
| P08 | Lowest and highest valid port | `"1"`, `"65535"` | `[1]`, `[65535]` | Unit | `[1]`, `[65535]`, ok | OK |
| P09 | Empty or missing | `""`, `"   "`, `None` | `ValueError` | Unit | `ValueError` for all, ok | OK |
| P10 | Port out of range | `"0"`, `"65536"`, `"99999999999"`, `"0-5"`, `"1-65536"` | `ValueError` | Unit | `ValueError` for all 5, ok | OK |
| P11 | Not a number | `"abc"`, `"80a"`, `"8.5"`, `"+5"`, `"-5"`, `"0x50"`, `"٣"` | `ValueError` | Unit | `ValueError` for all 7, ok | OK |
| P12 | Malformed list | `"80,"`, `",80"`, `"80,,22"` | `ValueError` | Unit | `ValueError` for all 3, ok | OK |
| P13 | Malformed range | `"1-2-3"`, `"80-"`, `"-80"` | `ValueError` | Unit | `ValueError` for all 3, ok | OK |
| P14 | Reversed range | `"100-10"` | `ValueError` | Unit | `ValueError`, ok | OK |
| P15 | One bad part invalidates everything | `"22,80,abc"`, `"22,100-10"` | `ValueError` | Unit | `ValueError` for both, ok | OK |
| P16 | Huge range fails before being expanded | `"1-99999999999999"` | `ValueError`, immediately (no giant list) | Unit | `ValueError` (duration not timed on its own), ok | OK |
| P17 | Large valid range | `"1-1024"` | list of 1024 ports, first 1, last 1024 | Unit | 1024 ports, first 1, last 1024, ok | OK |

### 2.2 expand_targets (including host names and IPv6)

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| T01 | CIDR excludes network and broadcast | `"10.0.0.0/30"` | `['10.0.0.1', '10.0.0.2']` | Unit | `['10.0.0.1', '10.0.0.2']`, ok | OK |
| T02 | /31 gives both addresses | `"10.0.0.0/31"` | `['10.0.0.0', '10.0.0.1']` | Unit | `['10.0.0.0', '10.0.0.1']`, ok | OK |
| T03 | /32 gives the single address | `"10.0.0.7/32"` | `['10.0.0.7']` | Unit | `['10.0.0.7']`, ok | OK |
| T04 | IPv6 single address (/128) | `"::1/128"` | `['::1']` | Unit | `['::1']`, ok | OK |
| T05 | IPv6 range | `"2001:db8::/126"` | `['2001:db8::1', '2001:db8::2', '2001:db8::3']` | Unit | the 3 expected addresses, ok | OK |
| T06 | Single IPv4 / IPv6 address | `"10.0.0.1"`, `"::1"`, `"fe80::1"` | one-element list with the same text | Unit | one-element list for each, ok | OK |
| T07 | Host name | `"servidor.lab"`, `"srv-01.lab"`, `"srv_01"`, `"localhost"` | one-element list with the same text | Unit | one-element list for each, ok | OK |
| T08 | Spaces around the target | `" 10.0.0.1 "` | `['10.0.0.1']` | Unit | `['10.0.0.1']`, ok | OK |
| T09 | Results are text, in numeric order | `"10.0.0.0/28"` | 14 hosts as `str`; `10.0.0.10` after `10.0.0.2` | Unit | /28: 14 hosts, `.1`, `.2` first, `.14` last; `str` checked on a /29, ok | OK |
| T10 | Largest accepted network | `"10.0.0.0/22"` | 1022 hosts, first `10.0.0.1`, last `10.0.3.254` | Unit | 1022 hosts, `10.0.0.1` to `10.0.3.254`, ok | OK |
| T11 | Network above MAX_HOSTS | `"10.0.0.0/21"`, `"10.0.0.0/8"`, `"2001:db8::/64"` | `ValueError` (before building the list) | Unit | `ValueError` for all (that no list is built was not checked), ok | OK |
| T12 | Empty or missing target | `None`, `""`, `"   "` | `ValueError` | Unit | `ValueError` for all, ok | OK |
| T13 | Malformed CIDR | `"abc/24"`, `"10.0.0.0/33"`, `"/24"`, `"10.0.0.0/"`, `"::1/129"` | `ValueError` | Unit | `ValueError` for all 5, ok | OK |
| T14 | CIDR with host bits set (design decision: strict) | `"10.0.0.5/24"` | `ValueError` | Unit | `ValueError`, ok | OK |
| T15 | Bad host names | `"10.0.0.1 10.0.0.2"`, `"a;b"`, `"a..b"`, `"-abc"`, `"é.lab"`, 64-character label | `ValueError` | Unit | `ValueError` for all 6, ok | OK |
| T16 | Badly written IP is not accepted as a host name | `"999.1.1.1"`, `"256.0.0.1"`, `"123"` | `ValueError` | Unit | `ValueError` for all 3, ok | OK |

### 2.3 open_ports

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| O01 | Group by host, sorted | open 443, 22, 80 on host `a` | `{"a": [22, 80, 443]}` | Unit | `{"a": [22, 80, 443]}`, ok | OK |
| O02 | Only open ports count | closed, filtered and error entries | `{}` | Unit | `{}` for each state, ok | OK |
| O03 | Host without open ports is left out | `a`: closed 22; `b`: open 22 | `{"b": [22]}` | Unit | `{"b": [22]}`, ok | OK |
| O04 | Empty list | `[]` | `{}` | Unit | `{}`, ok | OK |
| O05 | Duplicated entries | open 80 twice on `a` | `{"a": [80]}` | Unit | `{"a": [80]}`, ok | OK |

### 2.4 load_baseline

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| B01 | Valid file | `{"10.0.0.10": [22, 80], "10.0.0.50": [443]}` | the same dictionary | Unit | the same dictionary, ok | OK |
| B02 | Empty dictionary / host with no ports | `{}` , `{"a": []}` | `{}` , `{"a": []}` | Unit | `{}` and `{"10.0.0.10": []}` returned unchanged, ok | OK |
| B03 | Empty file | (0 bytes) | `ValueError` | Unit | `ValueError`, ok | OK |
| B04 | Malformed JSON | `{"a": [22,` | `ValueError` | Unit | `ValueError`, ok | OK |
| B05 | Not a dictionary | `["a"]`, `null`, `5` | `ValueError` | Unit | `ValueError` for all 3, ok | OK |
| B06 | Ports are not a list | `{"a": "22"}`, `{"a": 22}` | `ValueError` | Unit | `ValueError` for both, ok | OK |
| B07 | Port is not an integer | `{"a": [1.5]}`, `{"a": ["22"]}`, `{"a": [null]}` | `ValueError` | Unit | `ValueError` for all 3, ok | OK |
| B08 | Boolean is not a port | `{"a": [true]}` | `ValueError` | Unit | `ValueError`, ok | OK |
| B09 | File is not UTF-8 | bytes `ff fe 00` | `ValueError` | Unit | `ValueError`, ok | OK |
| B10 | File does not exist | path that does not exist | `OSError` (FileNotFoundError) | Unit | `OSError`, ok | OK |
| B11 | Folder instead of file | path of a folder | `OSError` | Unit | `OSError`, ok | OK |
| B12 | File without read permission | file with read denied | `OSError` (PermissionError) | Manual | | |
| B13 | Port range is not validated (known limitation) | `{"a": [0, 99999]}` | accepted, returned unchanged | Unit | | |

### 2.5 compare_baseline

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| C01 | No differences | baseline `{"a": [22]}`, scan: 22 open, 80 closed | both lists empty | Unit | both lists empty, ok | OK |
| C02 | Unexpected open port | baseline `{"a": [22]}`, scan: 22 and 3389 open | `unexpected_open: [3389]` | Unit | `unexpected_open: [3389]`, ok | OK |
| C03 | Expected port not open (closed, filtered or error) | baseline `{"a": [22, 80, 443]}`, scan: 22 closed, 443 filtered, 80 error | `expected_but_closed: [22, 80, 443]` | Unit | `expected_but_closed: [22, 80, 443]`, ok | OK |
| C04 | Port that was not scanned is ignored | baseline `{"a": [22, 636]}`, only 22 scanned (closed) | `expected_but_closed: [22]` (no 636) | Unit | `expected_but_closed: [22]`, ok | OK |
| C05 | Host in baseline was not scanned | baseline `{"b": [22]}`, scan only has `a` | `{"b": {both lists empty}}` | Unit | both lists empty for `b`, ok | OK |
| C06 | Host not in baseline is ignored | scan has `intruder`, baseline only `a` | result has only `a` | Unit | only `a` in the result, ok | OK |
| C07 | Lists are sorted | open 9000 and 80; expected 443, 22 closed | `[80, 9000]` and `[22, 443]` | Unit | `[80, 9000]` and `[22, 443]`, ok | OK |
| C08 | Empty inputs | `([], {})` | `{}` | Unit | `{}`, ok | OK |
| C09 | Arguments are not modified | any scan and baseline | same content after the call | Unit | both arguments unchanged, ok | OK |

### 2.6 grab_banner

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| G01 | Service sends a banner | `SSH-2.0-test\r\n` | `"SSH-2.0-test"` (no `\r\n`) | Unit | `"SSH-2.0-OpenSSH_9.6"`, no `\r\n`, ok | OK |
| G02 | Service sends nothing | silent server, timeout 0.3 | `""` after about 0.3 s | Unit | `""` with a silent peer (timeout 0.1; duration not measured), ok | OK |
| G03 | Peer closes without sending | connection closed | `""` | Unit | `""`, ok | OK |
| G04 | Invalid UTF-8 bytes | `\xff\xfeSSH\r\n` | text with replacement characters, no exception | Unit | two replacement characters + `FTP ready`, ok | OK |
| G05 | Banner larger than BANNER_SIZE | more bytes than BANNER_SIZE | at most BANNER_SIZE bytes read | Unit | exactly BANNER_SIZE characters, ok | OK |
| G06 | Connection reset | peer resets the connection | `""` (no exception) | Unit | `""` (reset simulated), ok | OK |

### 2.7 scan_port and scan

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| S01 | Open port with banner | local server with `SSH-2.0-OpenSSH...` | `state: open`, banner without `\r\n` | Unit | `open`, banner without `\r\n` (real local server), ok | OK |
| S02 | Open port without banner | silent local server, timeout 0.3 | `state: open`, `banner: ""` | Unit | `open`, banner `""` (real local server), ok | OK |
| S03 | Closed port, real (see section 5) | `127.0.0.1`, free port, timeout 1.0 | `state: closed` on Linux; may be `filtered` on Windows | Unit | `filtered` instead of `closed` on Windows (`test_closed`) | FAIL |
| S04 | Connection refused (simulated) | `ConnectionRefusedError` | `state: closed` | Unit | `closed`, ok | OK |
| S05 | No answer (simulated timeout) | `socket.timeout` | `state: filtered`, `banner: ""` | Unit | `filtered`, banner `""`, ok | OK |
| S06 | Unknown host | `host.invalid` | `state: error`, `banner: ""` | Unit | `error`, banner `""`, ok | OK |
| S07 | Network unreachable (simulated) | `OSError(101, ...)` | `state: error` | Unit | `error`, ok | OK |
| S08 | Connection reset is not "closed" (simulated) | `ConnectionResetError` | `state: error` | Unit | `error`, ok | OK |
| S09 | Result keys | any scan | exactly `host`, `port`, `state`, `banner` | Unit | the 4 keys, with the right types, ok | OK |
| S10 | IPv6 closed port (manual) | `::1`, port with no server | `closed` (Linux) / `filtered` if timeout < about 2 s (Windows) | Manual | | |
| S11 | scan keeps the order | 1 host, ports `[open, closed]` | results in the same order (host by host, port by port) | Unit | `test_scan_order`: order kept, but the closed port was `filtered`. Mocked `test_order` passed | FAIL |
| S12 | scan with empty lists | `([], [80])`, `(["127.0.0.1"], [])` | `[]` | Unit | `[]`, ok | OK |
| S13 | scan passes the timeout on | `timeout=0.5` | `scan_port` receives 0.5 for every call | Unit | every call received 0.37 (value used by the test), ok | OK |

## 3. T3 - logwatch.py

Fixtures used (read only): `tests/fixtures/auth.log` (year 2026), `tests/fixtures/auth_iso.log`, `tests/fixtures/eve.json`.

### 3.1 parse_timestamp

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| L01 | ISO, fraction and time zone ignored | `2026-12-11T14:03:21.123456+00:00 host`, year 2026 | `datetime(2026, 12, 11, 14, 3, 21)` | Unit | `datetime(2026, 12, 11, 14, 3, 21)`, ok | OK |
| L02 | Syslog uses the given year | `Dec 11 14:03:21 host`, year 2026 | `datetime(2026, 12, 11, 14, 3, 21)` | Unit | year 2025 given → `datetime(2025, 12, 11, 14, 3, 21)`, ok | OK |
| L03 | One-digit day (two spaces) | `Dec  1 09:00:00 x`, year 2026 | `datetime(2026, 12, 1, 9, 0, 0)` | Unit | `Dec  1 00:00:05` → `datetime(2026, 12, 1, 0, 0, 5)`, ok | OK |
| L04 | Impossible date | `Feb 30 09:00:00 x` | `None` | Unit | `None`, ok | OK |
| L05 | Hour out of range (ISO) | `2026-12-11T25:00:00 x` | `None` | Unit | | |
| L06 | Not a timestamp | `lixo`, `""` | `None` | Unit | `None` (`#### corrupted` and empty), ok | OK |
| L07 | 29 February depends on the year | `Feb 29 10:00:00 x` with 2028 and 2027 | `datetime(2028, 2, 29, 10, 0, 0)` and `None` | Unit | | |

### 3.2 parse_auth_line

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| A01 | Syslog, invalid user | `Dec 11 14:00:04 ... Failed password for invalid user admin from 203.0.113.50 port 40001 ssh2`, 2026 | `{timestamp: 2026-12-11 14:00:04, user: admin, ip: 203.0.113.50, port: 40001}` | Unit | the expected dictionary, ok | OK |
| A02 | ISO line, year not given | `2026-12-11T15:00:03.123459+00:00 ... Failed password for root from 10.0.0.25 port 44001 ssh2` | user `root`, ip `10.0.0.25`, port `44001` | Unit | user `root`, ip `10.0.0.25`, port 44001, ok | OK |
| A03 | Publickey and IPv6 | `Jan  5 09:15:00 host sshd[9]: Failed publickey for deploy from 2001:db8::10 port 43000 ssh2: ...`, 2027 | user `deploy`, ip `2001:db8::10`, port `43000` | Unit | user `deploy`, ip `2001:db8::10`, port 43000, ok | OK |
| A04 | Types of the result | any failed line | `port` is `int`, `ip` and `user` are `str` | Unit | `port` is `int`; user and ip equal the expected text, ok | OK |
| A05 | Lines that are not failed logins | `Accepted password ...`, `Invalid user admin from ...`, `#### corrupted line ####`, `""` | `None` | Unit | `None` for all, ok | OK |
| A06 | Failed line without timestamp | `Failed password for root from 203.0.113.99 port 1 ssh2` | `None` | Unit | `None`, ok | OK |
| A07 | Year not given, syslog line | `Dec 11 14:00:04 ... Failed password ...` | `timestamp.year` is the current year | Unit | current year, ok | OK |
| A08 | Line that is not text (known decision) | `None` | `TypeError` | Unit | | |

### 3.3 parse_auth_log

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| F01 | Syslog fixture | `auth.log`, year 2026 | 29 events | Unit | 29 events, ok | OK |
| F02 | ISO fixture | `auth_iso.log` | 7 events | Unit | 7 events, ok | OK |
| F03 | Empty file | 0 bytes | `[]` | Unit | `[]`, ok | OK |
| F04 | File does not exist | path that does not exist | `OSError` | Unit | `OSError`, ok | OK |
| F05 | Folder instead of file | path of a folder | `OSError` | Unit | | |
| F06 | Invalid UTF-8 in a line | bytes `ff fe` inside a line, valid lines around it | no exception; valid lines are still read | Unit | no exception; the valid line was read, ok | OK |
| F07 | Mixed lines | failed logins, accepted logins, garbage | only the failed logins, in file order | Unit | 2 failures among corrupted and empty lines, in file order (accepted logins not in this file), ok | OK |

### 3.4 detect_bruteforce

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| D01 | Default values on the fixture | `auth.log`, threshold 5, window 60 | `192.0.2.44` (6, `14:30:00`-`14:31:00`) and `203.0.113.50` (8, `14:00:00`-`14:00:28`) | Unit | the 2 expected alerts, ok | OK |
| D02 | Threshold means "more than" | `10.0.0.25` has exactly 5 failures in 48 s; threshold 5, then 4 | not reported with 5, reported with 4 | Unit | not reported with 5, reported with 4, ok | OK |
| D03 | Higher threshold | threshold 7, then 8 | only `203.0.113.50`, then `[]` | Unit | only `203.0.113.50`, then `[]`, ok | OK |
| D04 | Smaller window | threshold 5, window 30 | only `203.0.113.50` | Unit | only `203.0.113.50`, ok | OK |
| D05 | Window is inclusive | 6 failures 10 s apart (0 to 50 s), threshold 5, window 50 then 49 | 6 attempts reported, then `[]` | Unit | window 60: events 0 s and 60 s alert; 0 s and 61 s → `[]`, ok | OK |
| D06 | Events out of order | the same events, shuffled | same result as sorted | Unit | same result as sorted, ok | OK |
| D07 | Several IPs | 3 IPs above the threshold | list sorted by IP | Unit | 2 IPs, sorted by IP, ok | OK |
| D08 | Tie between two windows | 3 failures at 0, 1, 2 s and 3 at 1000, 1001, 1002 s; threshold 2, window 60 | the first window is kept | Unit | first window kept (events at 0, 1, 500, 501 s), ok | OK |
| D09 | first and last are ISO text | any alert | `"2026-12-11T14:00:00"` style strings | Unit | ISO text, ok | OK |
| D10 | Empty list | `[]` | `[]` | Unit | `[]`, ok | OK |
| D11 | Threshold 0 (known decision) | one IP with 1 failure, threshold 0 | reported | Unit | | |
| D12 | Negative window (known behaviour) | one event, window -1 | `IndexError` (sentinel.py does not allow it) | Unit | `IndexError` (2 events), ok | OK |

### 3.5 parse_eve

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| E01 | Fixture | `eve.json` | 7 objects, all with `event_type` `alert` | Unit | 7 objects, all `alert`, ok | OK |
| E02 | Empty file | 0 bytes | `[]` | Unit | `[]`, ok | OK |
| E03 | File does not exist | path that does not exist | `OSError` | Unit | `OSError`, ok | OK |
| E04 | Blank lines and malformed JSON | a truncated line `{"event_type": "alert"`, a blank line | ignored, no exception | Unit | ignored, no exception, ok | OK |
| E05 | Valid JSON that is not an object | `[1, 2]`, `5`, `"x"`, `null` | ignored | Unit | `[1, 2]` and `5` ignored (`"x"` and `null` not tested), ok | OK |
| E06 | Other event types | `flow`, `dns`, no `event_type` | ignored | Unit | `dns` and no `event_type` ignored, ok | OK |
| E07 | Invalid UTF-8 | bytes `ff fe` inside a line | no exception | Unit | | |

### 3.6 eve_stats

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| V01 | Fixture | `parse_eve(eve.json)` | `by_src_ip`: `203.0.113.50` 5, `10.0.0.99` 2; `by_signature`: 3 + 2 + 1 + `unknown` 1 | Unit | the expected counts, ok | OK |
| V02 | Alert without `src_ip` | `{"event_type": "alert"}` | counted as `unknown` in `by_src_ip` | Unit | counted as `unknown`, ok | OK |
| V03 | Alert without `alert`, with `alert: null`, or without `signature` | three alerts | signature `unknown` each time | Unit | `unknown` for each, ok | OK |
| V04 | Empty list | `[]` | `{"by_src_ip": {}, "by_signature": {}}` | Unit | both dictionaries empty, ok | OK |

## 4. utils.py and sentinel.py

### 4.1 Pseudonymisation

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| U01 | Format | `pseudonymize("jsilva", key, "USR")` | matches `USR_` + 8 hex characters | Unit | matches the format, ok | OK |
| U02 | Value is HMAC-SHA256 | same call | first 8 hex of `hmac(key, value, sha256)` | Unit | equal to the HMAC computed in the test, ok | OK |
| U03 | Stable | same value and key twice | identical results | Unit | identical, ok | OK |
| U04 | Different key | same value, other key | different result | Unit | different, ok | OK |
| U05 | Internal addresses | `10.0.0.5`, `172.16.3.4`, `192.168.1.1`, `127.0.0.1`, `fd00::1`, `fe80::1` | `True` | Unit | `True` for all, ok | OK |
| U06 | Public addresses and text | `8.8.8.8`, `203.0.113.50`, `172.32.0.1`, `2001:4860::8888`, `server.local`, `""` | `False` | Unit | `False` for all, ok | OK |
| U07 | User field always replaced | `{"user": "jsilva"}` | `user` becomes `USR_xxxxxxxx` | Unit | replaced by the `USR_` pseudonym, ok | OK |
| U08 | Internal IP field replaced | `{"ip": "10.0.0.25"}`, `{"src_ip": "192.168.1.7"}` | `IP_xxxxxxxx` | Unit | replaced by the `IP_` pseudonym, ok | OK |
| U09 | Public IP and host name unchanged | `{"ip": "203.0.113.50"}`, `{"host": "servidor.lab"}` | unchanged | Unit | unchanged, ok | OK |
| U10 | Other fields copied | `{"attempts": 5, "signature": "ET SCAN"}` | unchanged | Unit | unchanged, ok | OK |
| U11 | Originals are not modified | any list of records | original list and dictionaries unchanged | Unit | originals unchanged, ok | OK |
| U12 | Empty list | `[]` | `[]` | Unit | `[]`, ok | OK |

### 4.2 Reports

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| R01 | File name | tool `portscan`, `json`, 2027-01-15 14:32:10 | `portscan_20270115_143210.json` | Unit | `portscan_20270115_143210.json`, ok | OK |
| R02 | Invalid format | `"xml"` | `ValueError` | Unit | `ValueError`, ok | OK |
| R03 | JSON report and folder creation | new folder, list of dictionaries | file created, content equal to data, full path returned | Unit | folder and file created, content equal, full path returned, ok | OK |
| R04 | JSON with a dictionary | `{"a": 1}` | saved as JSON | Unit | dictionary saved and read back, ok | OK |
| R05 | Two reports in the same second | same tool and time twice | second is `..._2.json`, first one unchanged | Unit | `..._2.json`, first unchanged, ok | OK |
| R06 | Same, with a relative folder (regression) | `reports_dir="reports"`, twice | `reports/..._2.json`; no `reports/reports/` | Unit | `reports/..._2.json`, no `reports/reports/`, ok | OK |
| R07 | CSV report | list of dictionaries | columns from the first row; values read back equal | Unit | values read back equal, ok | OK |
| R08 | CSV with invalid data | `[]`, a dictionary, `[{"a": 1}, 5]` | `ValueError`; no file and no folder created | Unit | `ValueError`, nothing created, ok | OK |
| R09 | CSV formula injection | `{"a": "=1+1", "b": "@x", "c": "+1", "d": "-1", "e": -5, "f": "normal"}` | text values starting with `= + - @` get a leading `'`; `-5` and `normal` unchanged | Unit | `'` added to the 4 text values; `-5` and `normal` unchanged, ok | OK |
| R10 | CSV row with extra keys (known behaviour) | second row has a key the first does not | `ValueError` from the CSV writer | Unit | `ValueError`, ok | OK |

### 4.3 sentinel.py (manual)

| ID | Test case | Steps / input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| M01 | Key set | run with `SENTINEL_KEY` defined | no warning at start | Manual | | |
| M02 | Key not set | run without `SENTINEL_KEY` | warning shown; random key for the session | Manual | | |
| M03 | Invalid menu option | `x`, `99`, empty | `Invalid option.`, menu again | Manual | | |
| M04 | Scan, valid input | option 1: `127.0.0.1`, `80,443`, `1.0` | open ports listed; report saved in `reports/portscan_<date>_<time>.json` | Manual | | |
| M05 | Invalid target is asked again | `abc/24`, `10.0.0.0/8`, empty | message and the question is repeated | Manual | | |
| M06 | Invalid ports are asked again | `abc`, `0`, `70000`, `100-10`, empty | message and the question is repeated | Manual | | |
| M07 | Invalid timeout is asked again | `abc`, `-1`, `0`, `nan`, `inf`, `31` | message and the question is repeated; `1.0` is accepted | Manual | | |
| M08 | Pseudonymisation ON | option 9 (ON), then a scan of `127.0.0.1` | report has `host` as `IP_xxxxxxxx`; the key is never printed | Manual | | |
| M09 | Same key, same pseudonym | two scans with pseudonymisation ON and the same key | same `IP_xxxxxxxx` in both reports | Manual | | |
| M10 | Another key | change `SENTINEL_KEY`, scan again | different pseudonym | Manual | | |
| M11 | Pseudonymisation OFF | option 9 (OFF), scan | report has the real host | Manual | | |
| M12 | Audit, valid | option 2, baseline `{"127.0.0.1": [80, 443]}`, ports `80,443,8000` | `OK` or `DEVIATION` printed; report `portscan_baseline_*.json` with `host`, `status`, `unexpected_open`, `expected_but_closed` | Manual | | |
| M13 | Audit, missing or wrong baseline | file that does not exist, a folder, `{"a": "22"}`, invalid JSON | short message and the question is repeated | Manual | | |
| M14 | Ctrl+C at the menu | Ctrl+C | `User cancelled.` and the menu is shown again | Manual | | |
| M15 | Ctrl+C in a question | Ctrl+C while asked for ports | back to the menu, no traceback | Manual | | |
| M16 | Ctrl+C during a scan | `127.0.0.1`, `1-1000`, timeout `5`, then Ctrl+C | back to the menu, no traceback | Manual | | |
| M17 | End of input at the menu | Ctrl+Z then Enter (Windows) | `Input Closed. Bye` and the program exits | Manual | | |
| M18 | Input closed (redirected) | `"" \| py sentinel.py` | program exits; the menu does not repeat forever | Manual | | |
| M19 | Cannot write the report | make `reports` a file, then run a scan | short message, no traceback | Manual | | |
| M20 | Another tool with bad input | option 3, port `abc` | short message, back to the menu | Manual | | |
| M21 | Exit | option 0 | `Bye.` | Manual | | |
| M22 | SSH analysis, valid | option 4: log `tests/fixtures/auth.log`, threshold 4, window 60 | `29 failed login(s); 3 source(s) above the threshold.` and 3 lines (`10.0.0.25`, `192.0.2.44`, `203.0.113.50`); report `ssh_log_<date>_<time>.json` in `reports/` | Manual | | |
| M23 | SSH analysis, nothing found | same log, threshold 100 | `No source above the threshold. No report saved.`; no file created | Manual | | |
| M24 | SSH analysis, missing log | a path that does not exist | short message with no path; the question is repeated | Manual | | |
| M25 | SSH analysis, invalid threshold | `abc`, `-1`, `0`, then `5` | message and the question is repeated; `5` is accepted | Manual | | |
| M26 | SSH analysis, invalid window | `abc`, `0`, `-3`, then `60` | message and the question is repeated; `60` is accepted | Manual | | |
| M27 | SSH analysis with pseudonymisation ON | option 9 (ON), then option 4 on `auth.log` | in the report `10.0.0.25` is `IP_xxxxxxxx`; public addresses (`203.0.113.50`) are unchanged; the screen shows the real values; the key is never printed | Manual | | |
| M28 | Suricata statistics, valid | option 5: `tests/fixtures/eve.json` | 2 source IPs and 4 signatures (one is `unknown`) on screen; files `eve_src_ip_*.json` and `eve_signature_*.json` in `reports/` | Manual | | |
| M29 | Suricata statistics with pseudonymisation ON | option 9 (ON), then option 5 | in `eve_src_ip_*.json`, `10.0.0.99` is `IP_xxxxxxxx` and `203.0.113.50` is unchanged; `eve_signature_*.json` is unchanged | Manual | | |
| M30 | Suricata statistics, missing file | a path that does not exist | short message; the question is repeated | Manual | | |
| M31 | Suricata statistics, no alerts | an `eve.json` with only `flow` events (or empty) | message; no report created | Manual | | |
| M32 | Ctrl+C in the file question | options 4 and 5, Ctrl+C | `User cancelled.` and back to the menu | Manual | | |
| M33 | Log from December read in January | option 4 on a syslog log, when the current year is not the log year | dates show the current year (known limitation, see README) | Manual | | |

## 5. Failures that are explained

| Test | Environment | Why it fails | Evidence |
|---|---|---|---|
| `test_closed` (`tests/test_portscan.py`, row S03) | Windows 11, Python 3.15.3 | Windows takes about 2 s to refuse a connection on localhost, longer than the test timeout, so `scan_port` returns `filtered` (timeout 1.0 s) | `AssertionError: 'filtered' != 'closed'`; with timeout 5.0 s, `scan_port` returned `closed` after 2.02 s |
| `test_scan_order` (`tests/test_portscan.py`, row S11) | Windows 11, Python 3.15.3 | Windows takes about 2 s to refuse a connection on localhost, longer than the test timeout, so `scan_port` returns `filtered` (timeout 0.5 s) | got `[(62739, 'open'), (62745, 'filtered')]`, expected `closed` for the second port |

## 6. Summary of the run

| Item | Value |
|---|---|
| (a) Acceptance tests for T1, T3 and utils: run / passed / failed | 50 / 48 / 2 |
| (b) Own tests (`my_tests/`): run / passed / failed | 122 / 122 / 0 |
| (c) Acceptance tests for T2 and T4: run / passed / failed | 33 / 0 / 33 (44 errors counting subtests, all `NotImplementedError`). These tools were not implemented: the scope of our work is two tools, T1 and T3 |
| Manual tests run / passed / failed | |
| Failures explained in section 5 | `test_closed`, `test_scan_order` (a); the failures in (c) are explained in the table above |
