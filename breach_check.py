"""
breach_check.py
Checks whether a password has appeared in known data breaches, using the
"Have I Been Pwned" Pwned Passwords API.

Privacy design (k-anonymity):
  We NEVER send the full password or its full hash to the API.
  1. Compute SHA-1 hash of the password locally.
  2. Send only the first 5 hex characters of that hash to the API.
  3. The API returns ALL hash suffixes that share that 5-char prefix
     (thousands of them), along with how many times each has been seen
     in breaches.
  4. We check locally whether our password's full suffix is in that list.

This means the real password, and even its full hash, never leaves your
machine. This is the same technique used by browsers (e.g. Chrome's
password checkup feature).

Docs: https://haveibeenpwned.com/API/v3#PwnedPasswords
"""

import hashlib
import urllib.error
import urllib.request

API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
TIMEOUT_SECONDS = 6


class BreachCheckError(Exception):
    """Raised when the breach-check API can't be reached or fails."""


def _sha1(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def check_password_breach(password: str) -> int:
    """Return the number of times this password has appeared in known
    breaches (0 means not found). Raises BreachCheckError on network
    failure so callers can decide how to degrade gracefully.
    """
    if not password:
        return 0

    sha1_hash = _sha1(password)
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]

    url = API_URL.format(prefix=prefix)
    request = urllib.request.Request(
        url, headers={"User-Agent": "password-strength-breach-checker-project"}
    )

    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            body = response.read().decode("utf-8")
    except urllib.error.URLError as exc:
        raise BreachCheckError(f"Could not reach breach-check API: {exc}") from exc

    for line in body.splitlines():
        line_suffix, _, count = line.partition(":")
        if line_suffix == suffix:
            return int(count)

    return 0
