"""
strength.py
Password strength analysis using entropy estimation and common pattern detection.

No external dependencies — pure Python standard library.
"""

import math
import re
import string
from dataclasses import dataclass, field


# A small built-in list of extremely common passwords / fragments.
# For a real-world tool you'd load the top 10k-100k list from a file
# (e.g. SecLists' rockyou.txt), but we keep a compact set here so the
# project has zero external data dependencies out of the box.
COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123", "password1",
    "111111", "123123", "letmein", "welcome", "admin", "iloveyou",
    "monkey", "dragon", "football", "baseball", "sunshine", "princess",
    "qwerty123", "000000", "1q2w3e4r", "trustno1", "login", "starwars",
}

SEQUENTIAL_RUNS = [
    "0123456789", "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
]


@dataclass
class StrengthResult:
    score: int                 # 0-100
    label: str                 # Very Weak / Weak / Fair / Strong / Very Strong
    entropy_bits: float
    issues: list = field(default_factory=list)
    suggestions: list = field(default_factory=list)


def _char_pool_size(password: str) -> int:
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += len(string.punctuation)
    return pool or 1


def calculate_entropy(password: str) -> float:
    """Shannon-style entropy estimate: log2(pool_size) * length.

    This is a standard, simple approximation used by many strength
    meters (NIST-inspired). It rewards both length and character
    diversity, which is what actually slows down brute-force attacks.
    """
    pool = _char_pool_size(password)
    if not password:
        return 0.0
    return len(password) * math.log2(pool)


def _has_sequential_run(password: str, min_run: int = 4) -> bool:
    lower = password.lower()
    for run in SEQUENTIAL_RUNS:
        for i in range(len(run) - min_run + 1):
            chunk = run[i:i + min_run]
            if chunk in lower or chunk[::-1] in lower:
                return True
    return False


def _has_repeated_chars(password: str, min_run: int = 4) -> bool:
    return re.search(r"(.)\1{" + str(min_run - 1) + ",}", password) is not None


def analyze_password(password: str) -> StrengthResult:
    """Run entropy + heuristic checks and produce a human-readable result."""
    issues = []
    suggestions = []

    if not password:
        return StrengthResult(0, "Very Weak", 0.0, ["Password is empty"], ["Enter a password"])

    entropy = calculate_entropy(password)
    length = len(password)

    if length < 8:
        issues.append("Too short (under 8 characters)")
        suggestions.append("Use at least 12 characters")
    elif length < 12:
        suggestions.append("Consider 12+ characters for better security")

    if password.lower() in COMMON_PASSWORDS:
        issues.append("This is one of the most common passwords in the world")
        suggestions.append("Avoid dictionary words and well-known passwords")

    if not re.search(r"[A-Z]", password):
        issues.append("No uppercase letters")
        suggestions.append("Add uppercase letters")
    if not re.search(r"[a-z]", password):
        issues.append("No lowercase letters")
        suggestions.append("Add lowercase letters")
    if not re.search(r"[0-9]", password):
        issues.append("No numbers")
        suggestions.append("Add numbers")
    if not re.search(r"[^a-zA-Z0-9]", password):
        issues.append("No special characters")
        suggestions.append("Add special characters (e.g. !@#$%)")

    if _has_sequential_run(password):
        issues.append("Contains a sequential pattern (e.g. 'abcd', 'qwerty', '1234')")
        suggestions.append("Avoid keyboard or alphabetic sequences")

    if _has_repeated_chars(password):
        issues.append("Contains repeated characters (e.g. 'aaaa')")
        suggestions.append("Avoid repeating the same character")

    # Score: blend entropy (capped) with a penalty per issue found.
    entropy_score = min(entropy / 80 * 100, 100)  # 80 bits ~= very strong
    penalty = min(len(issues) * 12, 70)
    score = max(0, round(entropy_score - penalty))
    score = min(score, 100)

    if score < 20:
        label = "Very Weak"
    elif score < 40:
        label = "Weak"
    elif score < 60:
        label = "Fair"
    elif score < 80:
        label = "Strong"
    else:
        label = "Very Strong"

    return StrengthResult(score, label, round(entropy, 1), issues, suggestions)
