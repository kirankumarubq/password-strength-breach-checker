# 🔐 Password Strength & Breach Checker

A command-line tool that evaluates password strength using entropy and
pattern analysis, and checks whether a password has ever been exposed in a
known data breach — without ever sending your real password over the
network.

![Tests](https://github.com/<your-username>/password-strength-breach-checker/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

## Why this project

Weak and reused passwords are still one of the leading causes of account
compromise. This tool demonstrates two practical security concepts:

1. **Password strength estimation** — using Shannon entropy combined with
   heuristic checks (common passwords, sequences, repeated characters) to
   score how resistant a password is to brute-force / dictionary attacks.
2. **Breach checking via k-anonymity** — using the public
   [Have I Been Pwned Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords)
   to check if a password has leaked in a known breach, **without ever
   transmitting the password itself** — the same privacy-preserving
   technique used by Chrome's and Firefox's built-in password checkups.

## How the breach check stays private

```
Your password  →  SHA-1 hash locally  →  send only first 5 hex chars
                                        →  API returns ALL hashes sharing
                                           that prefix (thousands of them)
                                        →  match the full hash locally
```

Your password and even its full hash **never leave your machine**.

## Demo

```
$ python main.py --password "password"

Strength: Very Weak (0/100, ~37.6 bits of entropy)
Issues:
  - This is one of the most common passwords in the world
  - No uppercase letters
  - No numbers
  - No special characters
Suggestions:
  - Consider 12+ characters for better security
  - Avoid dictionary words and well-known passwords
  - Add uppercase letters
  - Add numbers
  - Add special characters (e.g. !@#$%)

Breach check: FOUND in 10,434,004 known breaches — do not use this password!
```

```
$ python main.py --password "Tr0ub4dor&3xKpL9!"

Strength: Very Strong (100/100, ~111.4 bits of entropy)

Breach check: Not found in known breaches
```

## Installation

Requires Python 3.9+. No external packages needed for the core tool —
only the standard library is used (pytest is only required to run tests).

```bash
git clone https://github.com/<your-username>/password-strength-breach-checker.git
cd password-strength-breach-checker
pip install -r requirements.txt   # only needed to run the test suite
```

## Usage

**Interactive (recommended — input is hidden, nothing saved to shell history):**
```bash
python main.py
```

**Check a single password directly:**
```bash
python main.py --password "YourPasswordHere"
```

**Check a list of passwords from a file (one per line):**
```bash
python main.py --file passwords.txt
```

**Offline mode (strength check only, no network call):**
```bash
python main.py --password "YourPasswordHere" --no-breach-check
```

## Running the tests

```bash
python -m pytest tests/ -v
```

13 unit tests cover entropy calculation, pattern detection, and the breach
API logic (mocked, so tests run fully offline).

## Project structure

```
.
├── main.py            # CLI entrypoint
├── strength.py        # Entropy + pattern-based strength scoring
├── breach_check.py     # HIBP k-anonymity breach lookup
├── tests/
│   ├── test_strength.py
│   └── test_breach_check.py
├── requirements.txt
└── .github/workflows/tests.yml   # CI: runs tests on every push/PR
```

## How the strength score works

- **Entropy** is estimated as `length × log2(character_pool_size)`, where
  the pool size grows with the variety of character classes used
  (lowercase, uppercase, digits, symbols). This is the same principle
  behind NIST's password guidance: length and unpredictability matter more
  than complexity rules alone.
- **Heuristic penalties** are applied for: being in a common-password list,
  missing character classes, containing sequential runs (`abcd`, `1234`,
  `qwerty`), and containing repeated-character runs (`aaaa`).
- The final score blends both signals into a 0–100 scale with a
  human-readable label (Very Weak → Very Strong).

## Possible extensions (good "v2" ideas if you build on this)

- Load a larger common-password list (e.g. SecLists' `rockyou.txt`) instead
  of the built-in compact list.
- Add a `--json` output mode for scripting / integration into other tools.
- Build a small Flask/FastAPI web UI around the same logic.
- Add zxcvbn-style pattern matching for more realistic crack-time estimates.

## Disclaimer

This tool is for educational purposes and personal password hygiene
checks. Never paste real, currently-in-use passwords into third-party
tools you don't trust — this project calls the reputable, widely-used HIBP
API, but always use the `--no-breach-check` flag if you want a fully
offline strength check only.

## License

MIT
