# Test plan - Sentinel Toolkit (T1 port scanner, utils.py, sentinel.py)

## 1. How to use this plan

- **Unit** rows are automated: run them and copy what happened into "Obtained result".
  - Acceptance tests (trainer): `py -m unittest discover -s tests -v`
  - Own tests: `py -m unittest discover -s my_tests -v`
- **Manual** rows are run by hand in `py sentinel.py`, or in the Python console.
- "Status": write `OK` if obtained = expected, `FAIL` otherwise (and explain it in section 4).
- Write the *real* output in "Obtained result". Do not copy the expected result.
- Only use `127.0.0.1` or the project lab (Lei n.º 109/2009).

**Environment used for the run** (fill in before running):

| Item | Value |
|---|---|
| Date | |
| Operating system | |
| Python version | |
| SENTINEL_KEY set? | |

## 2. T1 - portscan.py

### 2.1 parse_ports

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| P01 | Single port | `"80"` | `[80]` | Unit | | |
| P02 | Several ports | `"22,80,443"` | `[22, 80, 443]` | Unit | | |
| P03 | Output is sorted and unique | `"443,22,22"` | `[22, 443]` | Unit | | |
| P04 | Range | `"20-22"` | `[20, 21, 22]` | Unit | | |
| P05 | Range with equal ends is not reversed | `"80-80"` | `[80]` | Unit | | |
| P06 | Port overlapping a range | `"80,80,79-81"` | `[79, 80, 81]` | Unit | | |
| P07 | Spaces are ignored | `" 20 - 22 , 80 "` | `[20, 21, 22, 80]` | Unit | | |
| P08 | Lowest and highest valid port | `"1"`, `"65535"` | `[1]`, `[65535]` | Unit | | |
| P09 | Empty or missing | `""`, `"   "`, `None` | `ValueError` | Unit | | |
| P10 | Port out of range | `"0"`, `"65536"`, `"99999999999"`, `"0-5"`, `"1-65536"` | `ValueError` | Unit | | |
| P11 | Not a number | `"abc"`, `"80a"`, `"8.5"`, `"+5"`, `"-5"`, `"0x50"`, `"٣"` | `ValueError` | Unit | | |
| P12 | Malformed list | `"80,"`, `",80"`, `"80,,22"` | `ValueError` | Unit | | |
| P13 | Malformed range | `"1-2-3"`, `"80-"`, `"-80"` | `ValueError` | Unit | | |
| P14 | Reversed range | `"100-10"` | `ValueError` | Unit | | |
| P15 | One bad part invalidates everything | `"22,80,abc"`, `"22,100-10"` | `ValueError` | Unit | | |
| P16 | Huge range fails before being expanded | `"1-99999999999999"` | `ValueError`, immediately (no giant list) | Unit | | |
| P17 | Large valid range | `"1-1024"` | list of 1024 ports, first 1, last 1024 | Unit | | |

### 2.2 expand_targets (including host names and IPv6)

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| T01 | CIDR excludes network and broadcast | `"10.0.0.0/30"` | `['10.0.0.1', '10.0.0.2']` | Unit | | |
| T02 | /31 gives both addresses | `"10.0.0.0/31"` | `['10.0.0.0', '10.0.0.1']` | Unit | | |
| T03 | /32 gives the single address | `"10.0.0.7/32"` | `['10.0.0.7']` | Unit | | |
| T04 | IPv6 single address (/128) | `"::1/128"` | `['::1']` | Unit | | |
| T05 | IPv6 range | `"2001:db8::/126"` | `['2001:db8::1', '2001:db8::2', '2001:db8::3']` | Unit | | |
| T06 | Single IPv4 / IPv6 address | `"10.0.0.1"`, `"::1"`, `"fe80::1"` | one-element list with the same text | Unit | | |
| T07 | Host name | `"servidor.lab"`, `"srv-01.lab"`, `"srv_01"`, `"localhost"` | one-element list with the same text | Unit | | |
| T08 | Spaces around the target | `" 10.0.0.1 "` | `['10.0.0.1']` | Unit | | |
| T09 | Results are text, in numeric order | `"10.0.0.0/28"` | 14 hosts as `str`; `10.0.0.10` after `10.0.0.2` | Unit | | |
| T10 | Largest accepted network | `"10.0.0.0/22"` | 1022 hosts, first `10.0.0.1`, last `10.0.3.254` | Unit | | |
| T11 | Network above MAX_HOSTS | `"10.0.0.0/21"`, `"10.0.0.0/8"`, `"2001:db8::/64"` | `ValueError` (before building the list) | Unit | | |
| T12 | Empty or missing target | `None`, `""`, `"   "` | `ValueError` | Unit | | |
| T13 | Malformed CIDR | `"abc/24"`, `"10.0.0.0/33"`, `"/24"`, `"10.0.0.0/"`, `"::1/129"` | `ValueError` | Unit | | |
| T14 | CIDR with host bits set (design decision: strict) | `"10.0.0.5/24"` | `ValueError` | Unit | | |
| T15 | Bad host names | `"10.0.0.1 10.0.0.2"`, `"a;b"`, `"a..b"`, `"-abc"`, `"é.lab"`, 64-character label | `ValueError` | Unit | | |
| T16 | Badly written IP is not accepted as a host name | `"999.1.1.1"`, `"256.0.0.1"`, `"123"` | `ValueError` | Unit | | |

### 2.3 open_ports

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| O01 | Group by host, sorted | open 443, 22, 80 on host `a` | `{"a": [22, 80, 443]}` | Unit | | |
| O02 | Only open ports count | closed, filtered and error entries | `{}` | Unit | | |
| O03 | Host without open ports is left out | `a`: closed 22; `b`: open 22 | `{"b": [22]}` | Unit | | |
| O04 | Empty list | `[]` | `{}` | Unit | | |
| O05 | Duplicated entries | open 80 twice on `a` | `{"a": [80]}` | Unit | | |

### 2.4 load_baseline

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| B01 | Valid file | `{"10.0.0.10": [22, 80], "10.0.0.50": [443]}` | the same dictionary | Unit | | |
| B02 | Empty dictionary / host with no ports | `{}` , `{"a": []}` | `{}` , `{"a": []}` | Unit | | |
| B03 | Empty file | (0 bytes) | `ValueError` | Unit | | |
| B04 | Malformed JSON | `{"a": [22,` | `ValueError` | Unit | | |
| B05 | Not a dictionary | `["a"]`, `null`, `5` | `ValueError` | Unit | | |
| B06 | Ports are not a list | `{"a": "22"}`, `{"a": 22}` | `ValueError` | Unit | | |
| B07 | Port is not an integer | `{"a": [1.5]}`, `{"a": ["22"]}`, `{"a": [null]}` | `ValueError` | Unit | | |
| B08 | Boolean is not a port | `{"a": [true]}` | `ValueError` | Unit | | |
| B09 | File is not UTF-8 | bytes `ff fe 00` | `ValueError` | Unit | | |
| B10 | File does not exist | path that does not exist | `OSError` (FileNotFoundError) | Unit | | |
| B11 | Folder instead of file | path of a folder | `OSError` | Unit | | |
| B12 | File without read permission | file with read denied | `OSError` (PermissionError) | Manual | | |
| B13 | Port range is not validated (known limitation) | `{"a": [0, 99999]}` | accepted, returned unchanged | Unit | | |

### 2.5 compare_baseline

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| C01 | No differences | baseline `{"a": [22]}`, scan: 22 open, 80 closed | both lists empty | Unit | | |
| C02 | Unexpected open port | baseline `{"a": [22]}`, scan: 22 and 3389 open | `unexpected_open: [3389]` | Unit | | |
| C03 | Expected port not open (closed, filtered or error) | baseline `{"a": [22, 80, 443]}`, scan: 22 closed, 443 filtered, 80 error | `expected_but_closed: [22, 80, 443]` | Unit | | |
| C04 | Port that was not scanned is ignored | baseline `{"a": [22, 636]}`, only 22 scanned (closed) | `expected_but_closed: [22]` (no 636) | Unit | | |
| C05 | Host in baseline was not scanned | baseline `{"b": [22]}`, scan only has `a` | `{"b": {both lists empty}}` | Unit | | |
| C06 | Host not in baseline is ignored | scan has `intruder`, baseline only `a` | result has only `a` | Unit | | |
| C07 | Lists are sorted | open 9000 and 80; expected 443, 22 closed | `[80, 9000]` and `[22, 443]` | Unit | | |
| C08 | Empty inputs | `([], {})` | `{}` | Unit | | |
| C09 | Arguments are not modified | any scan and baseline | same content after the call | Unit | | |

### 2.6 grab_banner

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| G01 | Service sends a banner | `SSH-2.0-test\r\n` | `"SSH-2.0-test"` (no `\r\n`) | Unit | | |
| G02 | Service sends nothing | silent server, timeout 0.3 | `""` after about 0.3 s | Unit | | |
| G03 | Peer closes without sending | connection closed | `""` | Unit | | |
| G04 | Invalid UTF-8 bytes | `\xff\xfeSSH\r\n` | text with replacement characters, no exception | Unit | | |
| G05 | Banner larger than BANNER_SIZE | more bytes than BANNER_SIZE | at most BANNER_SIZE bytes read | Unit | | |
| G06 | Connection reset | peer resets the connection | `""` (no exception) | Unit | | |

### 2.7 scan_port and scan

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| S01 | Open port with banner | local server with `SSH-2.0-OpenSSH...` | `state: open`, banner without `\r\n` | Unit | | |
| S02 | Open port without banner | silent local server, timeout 0.3 | `state: open`, `banner: ""` | Unit | | |
| S03 | Closed port, real (see section 4) | `127.0.0.1`, free port, timeout 1.0 | `state: closed` on Linux; may be `filtered` on Windows | Unit | | |
| S04 | Connection refused (simulated) | `ConnectionRefusedError` | `state: closed` | Unit | | |
| S05 | No answer (simulated timeout) | `socket.timeout` | `state: filtered`, `banner: ""` | Unit | | |
| S06 | Unknown host | `host.invalid` | `state: error`, `banner: ""` | Unit | | |
| S07 | Network unreachable (simulated) | `OSError(101, ...)` | `state: error` | Unit | | |
| S08 | Connection reset is not "closed" (simulated) | `ConnectionResetError` | `state: error` | Unit | | |
| S09 | Result keys | any scan | exactly `host`, `port`, `state`, `banner` | Unit | | |
| S10 | IPv6 closed port (manual) | `::1`, port with no server | `closed` (Linux) / `filtered` if timeout < about 2 s (Windows) | Manual | | |
| S11 | scan keeps the order | 1 host, ports `[open, closed]` | results in the same order (host by host, port by port) | Unit | | |
| S12 | scan with empty lists | `([], [80])`, `(["127.0.0.1"], [])` | `[]` | Unit | | |
| S13 | scan passes the timeout on | `timeout=0.5` | `scan_port` receives 0.5 for every call | Unit | | |

## 3. utils.py and sentinel.py

### 3.1 Pseudonymisation

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| U01 | Format | `pseudonymize("jsilva", key, "USR")` | matches `USR_` + 8 hex characters | Unit | | |
| U02 | Value is HMAC-SHA256 | same call | first 8 hex of `hmac(key, value, sha256)` | Unit | | |
| U03 | Stable | same value and key twice | identical results | Unit | | |
| U04 | Different key | same value, other key | different result | Unit | | |
| U05 | Internal addresses | `10.0.0.5`, `172.16.3.4`, `192.168.1.1`, `127.0.0.1`, `fd00::1`, `fe80::1` | `True` | Unit | | |
| U06 | Public addresses and text | `8.8.8.8`, `203.0.113.50`, `172.32.0.1`, `2001:4860::8888`, `server.local`, `""` | `False` | Unit | | |
| U07 | User field always replaced | `{"user": "jsilva"}` | `user` becomes `USR_xxxxxxxx` | Unit | | |
| U08 | Internal IP field replaced | `{"ip": "10.0.0.25"}`, `{"src_ip": "192.168.1.7"}` | `IP_xxxxxxxx` | Unit | | |
| U09 | Public IP and host name unchanged | `{"ip": "203.0.113.50"}`, `{"host": "servidor.lab"}` | unchanged | Unit | | |
| U10 | Other fields copied | `{"attempts": 5, "signature": "ET SCAN"}` | unchanged | Unit | | |
| U11 | Originals are not modified | any list of records | original list and dictionaries unchanged | Unit | | |
| U12 | Empty list | `[]` | `[]` | Unit | | |

### 3.2 Reports

| ID | Test case | Input | Expected result | Type | Obtained result | Status |
|---|---|---|---|---|---|---|
| R01 | File name | tool `portscan`, `json`, 2027-01-15 14:32:10 | `portscan_20270115_143210.json` | Unit | | |
| R02 | Invalid format | `"xml"` | `ValueError` | Unit | | |
| R03 | JSON report and folder creation | new folder, list of dictionaries | file created, content equal to data, full path returned | Unit | | |
| R04 | JSON with a dictionary | `{"a": 1}` | saved as JSON | Unit | | |
| R05 | Two reports in the same second | same tool and time twice | second is `..._2.json`, first one unchanged | Unit | | |
| R06 | Same, with a relative folder (regression) | `reports_dir="reports"`, twice | `reports/..._2.json`; no `reports/reports/` | Unit | | |
| R07 | CSV report | list of dictionaries | columns from the first row; values read back equal | Unit | | |
| R08 | CSV with invalid data | `[]`, a dictionary, `[{"a": 1}, 5]` | `ValueError`; no file and no folder created | Unit | | |
| R09 | CSV formula injection | `{"a": "=1+1", "b": "@x", "c": "+1", "d": "-1", "e": -5, "f": "normal"}` | text values starting with `= + - @` get a leading `'`; `-5` and `normal` unchanged | Unit | | |
| R10 | CSV row with extra keys (known behaviour) | second row has a key the first does not | `ValueError` from the CSV writer | Unit | | |

### 3.3 sentinel.py (manual)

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

## 4. Failures that are explained

| Test | Environment | Why it fails | Evidence |
|---|---|---|---|
| `test_closed`, `test_scan_order` (`tests/test_portscan.py`) | Windows | A connection to a closed port is only refused after about 2 s on Windows; the tests use timeouts of 1.0 s and 0.5 s, so the connection times out first and `scan_port` correctly returns `filtered` | `scan_port("127.0.0.1", 54321, 5.0)` returned `closed` after 2.04 s |
| (fill in) | | | |

## 5. Summary of the run

| Item | Value |
|---|---|
| Acceptance tests run / passed / failed | |
| Own tests run / passed / failed | |
| Manual tests run / passed / failed | |
| Failures explained in section 4 | |
