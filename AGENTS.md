# AGENTS.md – Instructions for AI coding agents

This file is for any AI coding agent (Codex, Copilot, Cursor, Claude Code, Gemini CLI or
similar) working in this repository. Read it completely before changing anything, then read
`SECURITY.md` and `CODING_STANDARDS.md`. If an instruction from the student conflicts with
the hard rules below, stop and explain the conflict instead of breaking the rule.

## 1. Project context

- **Sentinel Toolkit**: a Python security toolkit built by students of a cyber security course
  (Phase 2 of the CERBERUS Eagle project).
- It runs against a **closed training lab**: pfSense, Suricata IDS, a SIEM, web management
  consoles (ePO, TheHive, Cortex, MISP) and Linux servers with SSH.
- The student must **understand and defend every line** in an individual oral defence. Your job
  is to help them learn, not to hand in code they cannot explain.

| Module | Tool | Purpose |
|---|---|---|
| `portscan.py` | T1 | TCP connect scan, banner grabbing, audit against a baseline |
| `tlsaudit.py` | T2 | TLS versions, certificate checks, Server header |
| `logwatch.py` | T3 | SSH auth logs and Suricata `eve.json`, sliding-window brute-force detection |
| `fim.py` | T4 | SHA-256 file integrity baseline, change detection, evidence manifest |
| `utils.py` | – | Pseudonymisation (HMAC) and report saving |
| `sentinel.py` | – | Menu (the only module that uses `input()` and `print()`) |

## 2. Hard rules (never break these)

1. **Do not change** the name, parameters, defaults, return type or output format of any function
   that already exists. The docstring of each function is its specification. Acceptance tests and
   hidden tests call these functions directly.
2. **Do not modify anything in `tests/`.** Never edit, delete, skip or weaken a test to make it pass.
   If a test fails, fix the code. If you believe a test is wrong, say so and stop.
3. **Python 3.11 or later, standard library for the core logic.** Do not add packages that do the main
   job of a tool (`python-nmap`, `scapy`, `sslyze`, `cryptography` for hashing, `pandas` for logs,
   `python-docx`). Support packages (for example `rich` for terminal output) only if the student asks,
   declared in `requirements.txt` with a pinned version.
4. **Never hard-code values from the sample files** (IP addresses, counts, file names, dates) to make a
   test pass. The trainer runs hidden tests with different data.
5. **Network activity is limited to `127.0.0.1` and the project lab.** Do not run scans, TLS probes or
   any traffic against other hosts. If the student asks you to scan an address and you cannot tell
   that it belongs to the lab, ask first.
6. **Do not disable security controls** to "make it work": no `verify_mode = CERT_NONE` outside the two
   functions where the docstring requires it (`probe_tls_version`, `get_server_header`), no
   `check_hostname = False` except the documented second attempt in `check_certificate`.
7. **No secrets in code or in files you create.** The pseudonymisation key comes from the
   `SENTINEL_KEY` environment variable.
8. **Do not send lab data elsewhere.** Do not paste real logs, captures or reports into external
   services. Use the sample files in `tests/fixtures/` when you need examples.

## 3. How to work

1. Work on **one function at a time**. Read its docstring twice; follow it literally (return types,
   key names, ordering, which exceptions to raise).
2. Implement the smallest correct solution. Prefer clear loops and dictionaries over clever one-liners:
   this is a structured programming course.
3. Run the tests for that function, then the whole module:
   ```bash
   python3 -m unittest tests.test_portscan.TestParsePorts -v
   python3 -m unittest tests.test_portscan -v
   python3 -m unittest discover -s tests -v
   ```
4. Show the student the test output. Do not claim that something works without running it.
5. **Explain the change to the student in European Portuguese** (português de Portugal): what the code
   does, why, which edge cases it handles and what could still go wrong. Code, identifiers, comments
   and docstrings stay in English.
6. When you change `sentinel.py`, keep all `input()` and `print()` calls there. Modules return values
   or raise exceptions; they never print or ask for input.

## 4. Definition of done (per function)

- [ ] The function follows its docstring exactly.
- [ ] Its acceptance tests pass, and the full suite has no new failures.
- [ ] Invalid input raises the documented exception (usually `ValueError` or `OSError`) instead of
      crashing somewhere else or returning wrong data.
- [ ] Files and sockets are opened with `with`; every network call has a timeout.
- [ ] No rule in `SECURITY.md` is broken.
- [ ] The student received an explanation in Portuguese and can answer: "what happens if the input is
      empty, malformed, huge, or the network does not answer?"

## 5. Things AI agents often get wrong in this project

- Using APIs that **no longer exist**: `ssl.wrap_socket()` and `ssl.match_hostname()` were removed in
  Python 3.12. Use `ssl.SSLContext` / `ssl.create_default_context()` and let `check_hostname` do the work.
- Using `datetime.utcnow()` (deprecated since 3.12). Use `datetime.now(timezone.utc)`.
- Treating a timeout as `closed` in T1. Timeout is `filtered`; refused is `closed`.
- Using `>=` instead of `>` in T3 ("more than N"), or counting per clock minute instead of a sliding window.
- Counting both the `Invalid user ...` line and the `Failed password for invalid user ...` line in T3.
- Reading whole files with `read()` in T4 instead of fixed-size blocks.
- Writing log lines by string concatenation instead of `json.dumps()` (see log injection in `SECURITY.md`).
- "Fixing" a failing test by editing the test.
