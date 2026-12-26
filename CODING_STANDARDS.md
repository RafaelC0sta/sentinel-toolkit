# CODING_STANDARDS.md – How code is written in this project

## 1. Style

- Follow **PEP 8**: 4 spaces, lines up to about 100 characters, two blank lines between functions.
- Names in English: `snake_case` for functions and variables, `UPPER_CASE` for constants,
  descriptive names (`failed_logins`, not `fl` or `x`).
- Code, identifiers, comments and docstrings in **English**. Explanations to the student (from an AI
  agent) in **European Portuguese**.
- Comments explain **why**, not what: `# timeout means a firewall dropped the packet`, not
  `# set state to filtered`.

## 2. Structure

- **One responsibility per function.** If a function needs the word "and" to describe it, split it.
  Aim for functions under about 30 lines.
- **Modules do not talk to the user.** Only `sentinel.py` calls `input()` and `print()`. Modules receive
  parameters and return values or raise exceptions.
- **No global variables** except constants defined at the top of the module.
- **Keep the docstrings you were given.** Add docstrings to every new function: what it receives, what it
  returns, which exceptions it raises.
- Prefer **pure functions** (same input, same output, no side effects) for logic such as
  `parse_ports`, `compare`, `evaluate` and `detect_bruteforce`. Keep I/O (network, files) in small,
  separate functions. Pure functions are easy to test.
- Return **data structures** (lists, dictionaries) with the exact keys documented. Do not return
  formatted strings from modules; formatting belongs to `sentinel.py`.
- Avoid duplicated code: if the same validation appears twice, make it a function in `utils.py`
  or in `sentinel.py`.

## 3. Errors

- Invalid arguments: `raise ValueError("clear message with the bad value")`.
- Files that cannot be read: let `OSError` propagate unless the docstring says to skip the file.
- Network problems: translate into the documented result (`"filtered"`, `"error"`, `"untestable"`).
- In `sentinel.py`: catch expected exceptions, show a short message, ask again or return to the menu.

## 4. Tests

- **Acceptance tests** (`tests/`) are provided and must not be changed. Run them often:
  `python3 -m unittest discover -s tests -v`.
- **Your own tests** go in `my_tests/`, use `assert` (or `unittest`), run offline and use small sample
  files you create. Cover at least: empty or malformed file, file without read permission, unreachable
  host, invalid port or range, IPv6 input, closed or filtered port.
- Structure each test as **Arrange, Act, Assert**: prepare the data, call the function, check the result.
- Test edge cases on purpose: exactly N failures, two events exactly 60 seconds apart, port 1 and
  port 65535, an empty folder.
- Keep the **test plan** (case, input, expected result, obtained result) up to date as you go.

## 5. Debugging

- Read the traceback from the bottom up: the last line says what failed, the lines above say where.
- Use the VS Code debugger (breakpoints, step over/into, watch) instead of scattering `print()` calls.
  Remove any debug `print()` from modules before delivering.

## 6. Version control

- Small commits with clear messages: `T3: implement detect_bruteforce sliding window`.
- Never commit `reports/`, `fim_baseline.json`, `sentinel_fim.log`, `.env`, virtual environments or
  `__pycache__/` (see `.gitignore`).

## 7. README of the team

Each team writes `README.md` with: purpose of each tool, requirements and installation, how to run,
example output, how to run the tests, and **known limitations** (for example, TLS 1.0 not testable on
this client, scans inside the same VLAN not seen by pfSense).

## 8. Checklist before delivering

- [ ] `python3 -m unittest discover -s tests` passes (or every failure is explained in the test plan).
- [ ] `sentinel.py` never ends with a traceback, whatever the user types.
- [ ] Every report is saved in `reports/` with date and time in the name.
- [ ] Pseudonymisation option works and the key comes from `SENTINEL_KEY`.
- [ ] No secrets, no hard-coded sample values, no forbidden packages.
- [ ] Every team member can explain the code of their tool.
