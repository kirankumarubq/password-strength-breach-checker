#!/usr/bin/env python3
"""
Password Strength & Breach Checker
-----------------------------------
A CLI tool that:
  1. Scores a password's strength using entropy + pattern heuristics.
  2. Checks whether it has appeared in known data breaches (via the
     Have I Been Pwned Pwned Passwords API, using k-anonymity so the
     real password never leaves your machine).

Usage:
    python main.py                      # interactive prompt, hidden input
    python main.py --password "Str0ng!" # check a single password directly
    python main.py --file passwords.txt # check a list of passwords (one per line)
    python main.py --no-breach-check    # skip the network call, strength only
"""

import argparse
import getpass
import sys

from strength import analyze_password
from breach_check import check_password_breach, BreachCheckError


RESET = "\033[0m"
BOLD = "\033[1m"
COLORS = {
    "Very Weak": "\033[91m",   # red
    "Weak": "\033[91m",
    "Fair": "\033[93m",        # yellow
    "Strong": "\033[92m",      # green
    "Very Strong": "\033[92m",
}


def _color(text: str, label: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"{COLORS.get(label, '')}{text}{RESET}"


def check_one(password: str, do_breach_check: bool) -> None:
    result = analyze_password(password)

    print(f"\n{BOLD}Strength:{RESET} {_color(result.label, result.label)} "
          f"({result.score}/100, ~{result.entropy_bits} bits of entropy)")

    if result.issues:
        print(f"{BOLD}Issues:{RESET}")
        for issue in result.issues:
            print(f"  - {issue}")

    if result.suggestions:
        print(f"{BOLD}Suggestions:{RESET}")
        for suggestion in result.suggestions:
            print(f"  - {suggestion}")

    if do_breach_check:
        print(f"\n{BOLD}Breach check:{RESET} ", end="")
        try:
            count = check_password_breach(password)
        except BreachCheckError as exc:
            print(f"skipped ({exc})")
        else:
            if count:
                print(_color(
                    f"FOUND in {count:,} known breaches — do not use this password!",
                    "Very Weak",
                ))
            else:
                print(_color("Not found in known breaches", "Strong"))


def check_file(path: str, do_breach_check: bool) -> None:
    with open(path, "r", encoding="utf-8") as f:
        passwords = [line.strip() for line in f if line.strip()]

    print(f"Checking {len(passwords)} password(s) from {path}...\n")
    for i, pw in enumerate(passwords, start=1):
        print(f"{BOLD}--- #{i} ---{RESET}")
        check_one(pw, do_breach_check)
        print()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Check password strength and whether it's been breached."
    )
    parser.add_argument("--password", "-p", help="Password to check (visible in shell history — prefer interactive mode)")
    parser.add_argument("--file", "-f", help="Path to a file with one password per line")
    parser.add_argument("--no-breach-check", action="store_true", help="Skip the online breach check (offline / air-gapped mode)")
    args = parser.parse_args()

    do_breach_check = not args.no_breach_check

    if args.file:
        check_file(args.file, do_breach_check)
    elif args.password:
        check_one(args.password, do_breach_check)
    else:
        password = getpass.getpass("Enter password to check (input hidden): ")
        check_one(password, do_breach_check)


if __name__ == "__main__":
    main()
