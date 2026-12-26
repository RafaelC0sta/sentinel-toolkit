# SECURITY.md – Secure coding rules for the Sentinel Toolkit

A security tool with security bugs is worse than no tool: it gives false confidence and becomes an
attack surface. Every rule below applies to code written by students **and** by AI agents.

## 1. Input validation

- **Validate at the boundary.** All values typed by the user are validated in `sentinel.py` before
  calling a module. Modules also validate their own arguments and raise `ValueError` with a clear message.
- **Allow-list, do not block-list.** Accept only what is valid (digits, ranges inside 1–65535, a real
  IP address or CIDR) instead of trying to remove "bad" characters.
- **Use the standard parsers.** `ipaddress.ip_address()` and `ipaddress.ip_network()` for IPs and ranges,
  `int()` inside `try/except ValueError` for numbers. Never parse IP addresses with your own regex.
- **Limit sizes.** A CIDR larger than `MAX_HOSTS`, a banner larger than `BANNER_SIZE`, a negative or
  huge timeout: reject or cap them. Unlimited input is a denial of service waiting to happen.
- **Paths:** check that files and folders exist before using them (`os.path.isfile`, `os.path.isdir`)
  and handle `OSError` anyway (the file can disappear between the check and the use).

## 2. Dangerous functions: never use them

| Do not use | Why | Use instead |
|---|---|---|
| `eval()`, `exec()` | Runs arbitrary code from data | Explicit parsing (`int()`, `json.loads()`) |
| `os.system()`, `subprocess` with `shell=True` | Command injection | Not needed in this project |
| `pickle.load()` on any file | Runs code while loading | `json.load()` |
| `input()` inside modules | Breaks tests and separation of concerns | Pass values as parameters |
| `except:` or `except Exception: pass` | Hides bugs and attacks | Catch specific exceptions and handle them |

## 3. Network code (T1, T2)

- **Every network operation has a timeout.** `socket.create_connection((host, port), timeout=...)`;
  call `settimeout()` again before `recv()`.
- **Always close sockets** with `with`. Leaked sockets exhaust file descriptors during large scans.
- **Read a bounded amount** of data (`recv(BANNER_SIZE)`), and decode with
  `decode("utf-8", errors="replace")`: banners are attacker-controlled bytes.
- **Never trust a banner** to identify a service or version for certain: it can be changed or faked.
- **Scope:** scan only the lab. Keep scans small and slow enough not to disrupt services.
- **Tests stay local:** tests use only `127.0.0.1` or mocks, never real hosts.

## 4. TLS (T2)

- Verify certificates by default: `ssl.create_default_context(cafile=...)` keeps
  `check_hostname=True` and `verify_mode=CERT_REQUIRED`.
- Disabling verification is allowed **only** where the docstring says so (`probe_tls_version` and
  `get_server_header`), because those functions test something else. Never copy that context elsewhere.
- Never report PASS for something you could not test. If the client cannot offer TLS 1.0/1.1, the
  answer is INCONCLUSIVE.
- Pass the internal CA certificate (`cafile`) instead of turning verification off.

## 5. Cryptography and secrets

- **Integrity:** SHA-256 (`hashlib.sha256`). Do not use MD5 or SHA-1 to prove integrity.
- **Pseudonyms:** HMAC-SHA256 (`hmac.new(key, value, hashlib.sha256)`), not a plain hash: a plain
  SHA-256 of a username or a private IP can be reversed by trying every possible value.
- **Comparing secrets or digests:** `hmac.compare_digest(a, b)`, not `==`.
- **Random keys:** `secrets.token_bytes()` or `os.urandom()`, never the `random` module.
- **Secrets live in environment variables** (`SENTINEL_KEY`), never in code, in reports, in Git or in
  screenshots. Do not print the key.

## 6. Files, logs and reports

- Open files with `with open(path, encoding="utf-8")`; for logs use `errors="replace"`, because real
  logs contain invalid bytes.
- **Read large files in blocks** (`f.read(CHUNK_SIZE)` in a loop) or line by line. Never load a memory
  dump or a multi-GB log with a single `read()`.
- **Log injection:** a file name or a banner can contain a newline and forge an extra log line. Write
  every log record with `json.dumps(record)` plus `"\n"`, never by concatenating strings.
- **CSV / formula injection:** a value starting with `=`, `+`, `-` or `@` can become a formula when the
  CSV is opened in Excel. If you write attacker-controlled values (banners, file names, user names) to
  CSV, prefix such values with a single quote `'`.
- **Do not overwrite evidence:** the FIM log is opened in append mode (`"a"`); reports never overwrite
  an existing file.
- **Reports contain sensitive data** (IP addresses, user names, open ports). Keep them out of Git
  (`.gitignore`) and share them only through the official channel (Teams).
- **Symbolic links:** `os.walk()` does not follow directory links by default (`followlinks=False`); keep
  it that way to avoid loops and to avoid hashing files outside the monitored folder.

## 7. Error handling

- Catch the **specific** exception you expect (`ConnectionRefusedError`, `socket.timeout`,
  `FileNotFoundError`, `json.JSONDecodeError`, `ValueError`) and turn it into a documented result or a
  clear message.
- Malformed input (a corrupted log line, a truncated JSON line) is **skipped**, not fatal.
- The user never sees a traceback in `sentinel.py`: show a short message and return to the menu.
- Do not leak internal details in messages shown to the user (full paths of other users, keys).

## 8. Privacy (GDPR / RGPD)

- Logs and reports contain personal data (user names, IP addresses). Apply **data minimisation**
  (GDPR art. 5(1)(c)): enable pseudonymisation in reports that leave the lab.
- **Do not paste real lab logs or reports into AI chats or online tools.** Use the sample files in
  `tests/fixtures/` or invented data.

## 9. Dependencies and AI-generated code

- Prefer the standard library. Each extra package is code you did not review.
- If a support package is approved, install it from the official PyPI, check the exact name (typosquatted
  packages imitate popular names) and pin the version in `requirements.txt`.
- **Review every line an AI agent writes.** Check unknown functions in the official documentation
  (https://docs.python.org/3/) before trusting them: agents sometimes invent functions or use APIs that
  were removed (`ssl.wrap_socket`, `ssl.match_hostname`).
- If you cannot explain a line in the defence, it does not count as your work.

## 10. Ethics and law

- Tools that generate traffic (T1, T2) are used **only** inside the project lab.
- Accessing a system without authorisation may be a crime under the Portuguese Cybercrime Law
  (Lei n.º 109/2009, art. 6.º, acesso ilegítimo).
- In real work, a scan starts only after written authorisation that defines the scope (addresses,
  time window and contacts).
