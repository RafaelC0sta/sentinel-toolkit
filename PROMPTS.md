# PROMPTS.md – Example prompts for working with an AI agent

Good prompts are small and specific: one function, one goal, tests included. Always ask the agent
to follow `AGENTS.md`, `SECURITY.md` and `CODING_STANDARDS.md`.

## 1. Understand before coding

```text
Read AGENTS.md, SECURITY.md and CODING_STANDARDS.md. Then explain to me, in European Portuguese,
what the function parse_ports in portscan.py must do according to its docstring, which inputs are
valid, which must raise ValueError, and which tests in tests/test_portscan.py check it.
Do not write code yet.
```

## 2. Implement one function

```text
Implement only the function parse_ports in portscan.py, following its docstring, AGENTS.md and
SECURITY.md. Do not change any other function and do not touch tests/. Then run
python3 -m unittest tests.test_portscan.TestParsePorts -v and show me the output.
Explain the code to me in European Portuguese, line by line.
```

## 3. Fix a failing test

```text
The test test_threshold_is_more_than in tests/test_logwatch.py fails. Show me the failure, explain
the cause in European Portuguese and fix the code in logwatch.py. Do not modify the test.
```

## 4. Security review

```text
Review fim.py against SECURITY.md. List every problem you find (file handling, error handling,
log injection, memory use with large files), explain each one in European Portuguese and propose
the smallest fix. Do not change function signatures.
```

## 5. Validation in sentinel.py

```text
Change sentinel.py so that every input() is validated in a loop and asks again on invalid values
(IP address or CIDR, ports 1-65535, numbers, existing files and folders). Use helper functions,
reuse portscan.parse_ports and portscan.expand_targets, and never let the program end with a
traceback. Keep all input() and print() in sentinel.py. Explain the changes in European Portuguese.
```

## 6. Own tests

```text
Create my_tests/test_my_portscan.py with tests for edge cases that the acceptance tests do not
cover: port 1 and 65535, spaces around ranges, a /31 network. Use only the standard library and no
network access. Also give me the rows to add to our test plan (case, input, expected result).
```

## 7. Prepare for the defence

```text
Ask me 5 questions, in European Portuguese, that an examiner could ask about my implementation
of detect_bruteforce in logwatch.py (edge cases, complexity, why a sliding window). Wait for my
answer to each question before giving feedback.
```

## Prompts to avoid

- "Do the whole project." (you will not be able to defend it)
- "Make the tests pass." (the agent may hard-code values or edit tests)
- "Scan this IP for me." (outside the lab, it may be a crime)
- Pasting real lab logs or reports into an online chat (personal data).
