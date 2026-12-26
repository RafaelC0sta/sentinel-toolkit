# Sentinel Toolkit – Starting package

Phase 2 of the CERBERUS Eagle project. Read this file before writing any code.

## 0. Day 1 – get the toolkit running

The only goal for the first session is to have the program and the tests running on every
team member's computer.

1. Install Python 3.11 or later and check it: `python3 --version` (Windows: `py --version`).
2. Unzip the package and open the `sentinel` folder in VS Code.
3. Run the program: `python3 sentinel.py`. The menu must appear. Choose a few options: each one
   shows "This function is not implemented yet." Choose 0 to exit.
4. Run the tests: `python3 -m unittest discover -s tests`. They must **run** and fail with
   `NotImplementedError` (that is expected today).
5. Set the pseudonymisation key (see section 4) and run the program again: the warning about
   `SENTINEL_KEY` must disappear.
6. Decide who is responsible for each tool (T1, T2, T3, T4).
7. If you use an AI agent, read `AGENTS.md`, `SECURITY.md`, `CODING_STANDARDS.md` and `PROMPTS.md`
   first, and open the `sentinel` folder (where `AGENTS.md` is) as the agent's working folder.

Done for today when steps 1 to 6 work for every team member.

## Reference documents in this package

| File | For whom | Content |
|---|---|---|
| `INSTRUCTIONS.md` | Team | What to do, rules, how to run, how to test |
| `AGENTS.md` | AI agents (and the team) | Hard rules, workflow and definition of done for coding agents |
| `CLAUDE.md` | Claude Code | Imports `AGENTS.md` |
| `SECURITY.md` | Team and agents | Secure coding rules for this toolkit |
| `CODING_STANDARDS.md` | Team and agents | Style, structure, errors, tests, Git, checklist |
| `PROMPTS.md` | Team | Example prompts for working with an AI agent |

## 1. Folder structure

```
sentinel/
├── sentinel.py            main program (menu) – you must change it
├── utils.py               pseudonymisation and reports
├── portscan.py            T1 – port scanner
├── tlsaudit.py            T2 – TLS and service auditor
├── logwatch.py            T3 – log analyser
├── fim.py                 T4 – integrity monitor and evidence hashing
├── INSTRUCTIONS.md        this file
├── AGENTS.md, CLAUDE.md   instructions for AI coding agents
├── SECURITY.md            secure coding rules
├── CODING_STANDARDS.md    style, structure and tests
├── PROMPTS.md             example prompts for AI agents
└── tests/                 acceptance tests (do not change)
    ├── helpers.py
    ├── test_utils.py
    ├── test_portscan.py
    ├── test_tlsaudit.py
    ├── test_logwatch.py
    ├── test_fim.py
    └── fixtures/          sample files used by the tests
```

## 2. What you must do

1. **Implement every function** that contains `raise NotImplementedError`. The docstring
   of each function says exactly what it receives, what it returns and which errors it
   raises. Replace the `raise NotImplementedError(...)` line with your code.
2. You may add helper functions, constants and modules.
3. **Do not change** the names, parameters, return values or output formats of the
   functions you were given: the acceptance tests and the trainer's tests depend on them.
4. **Change `sentinel.py`** so that it:
   - validates every value typed by the user and asks again instead of crashing
     (IP address or CIDR range, ports between 1 and 65535, numbers, existing files and folders);
   - saves every result in the `reports` folder with `utils.save_report`, applying
     `utils.pseudonymize_records` when the pseudonymisation option is ON.
   The places where a report must be saved are marked with `# TODO`.
5. Write your **own test plan** and your own tests (see section 5).
6. Write a **README.md** for your toolkit: purpose of each tool, installation, usage,
   example output and known limitations.

## 3. Rules

- Python 3.11 or later. The core logic of each tool must be written by the team;
  packages that perform the main task of a tool (for example, python-nmap, scapy or
  sslyze) are not allowed.
- Single-purpose functions with docstrings; no global variables other than constants.
- Invalid input, timeouts, unreachable hosts and missing or malformed files must never
  crash the program.
- **Only scan systems inside the project lab.** Scanning third-party systems without
  authorization may be a criminal offense (Lei n.º 109/2009).

## 4. Running the program

```bash
cd sentinel
python3 sentinel.py            # macOS / Linux
py sentinel.py                 # Windows
```

Set the pseudonymisation key before running (otherwise a random key is used and the
pseudonyms change every session):

```bash
export SENTINEL_KEY="choose-a-long-secret"      # macOS / Linux
set SENTINEL_KEY=choose-a-long-secret           # Windows (cmd)
```

## 5. Tests

### Acceptance tests (provided)

```bash
cd sentinel
python3 -m unittest discover -s tests -v                 # all tests
python3 -m unittest tests.test_logwatch -v              # only T3
python3 -m unittest tests.test_portscan.TestParsePorts -v
```

At the start every test fails with `NotImplementedError`. As you implement the functions,
the tests start to pass. The tests run offline: they use the files in `tests/fixtures`
and small servers started on 127.0.0.1.

During the assessment the trainer runs the original tests (your copy of `tests/` is
replaced) **and additional tests that are not distributed**. Writing code that only
works for the sample files will fail those tests.

### Your own tests

Create a separate folder (for example `my_tests/`) with your own tests using `assert`,
and a test plan with the columns: test case, input, expected result, obtained result.
Cover at least: empty or malformed file, file without read permission, unreachable host,
invalid port or range, IPv6 input and closed or filtered ports.

## 6. Using the tools in the lab

| Tool | In the lab |
|---|---|
| T1 | Create a baseline JSON with the ports that **should** be open on each Phase 1 server (see `tests/fixtures/baseline_example.json`) and use option 2. Run the scan so that the traffic crosses pfSense or reaches the IDS through port mirroring; the Suricata alert must reach the SIEM. |
| T2 | Audit the web interfaces of ePO, the SIEM, TheHive, Cortex and MISP. Give the tool your internal CA certificate (PEM); without it every internal certificate is "not trusted". |
| T3 | Copy `/var/log/auth.log` from a Linux server and `eve.json` from the IDS. Compare the T3 result with the alerts of your custom SSH rule and explain the differences. |
| T4 | The file `sentinel_fim.log` (one JSON object per line) must be collected by the SIEM agent (Elastic Agent or Splunk Universal Forwarder). |

## 7. Tips

- Read the docstring twice before writing code, and run the tests of that function often.
- Use the VS Code debugger (breakpoints, step over/into, watch) when a test fails.
- `tests/fixtures/auth.log` and `tests/fixtures/eve.json` are good examples of real
  log formats: open them and read them.
