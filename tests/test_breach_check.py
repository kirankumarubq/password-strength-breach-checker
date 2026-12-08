import sys
import os
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from breach_check import check_password_breach, _sha1, BreachCheckError


def test_sha1_hash_format():
    h = _sha1("password")
    assert len(h) == 40
    assert h == h.upper()


def test_empty_password_returns_zero():
    assert check_password_breach("") == 0


@patch("breach_check.urllib.request.urlopen")
def test_password_found_in_breach(mock_urlopen):
    # Simulate the API response: our password's hash suffix with a count.
    sha1_hash = _sha1("testpassword123")
    suffix = sha1_hash[5:]

    mock_response = MagicMock()
    mock_response.read.return_value = f"{suffix}:42\nAAAA1111:1".encode("utf-8")
    mock_response.__enter__.return_value = mock_response
    mock_urlopen.return_value = mock_response

    count = check_password_breach("testpassword123")
    assert count == 42


@patch("breach_check.urllib.request.urlopen")
def test_password_not_found_in_breach(mock_urlopen):
    mock_response = MagicMock()
    mock_response.read.return_value = b"FFFF0000:5\nAAAA1111:1"
    mock_response.__enter__.return_value = mock_response
    mock_urlopen.return_value = mock_response

    count = check_password_breach("some-unique-password-xyz")
    assert count == 0


@patch("breach_check.urllib.request.urlopen")
def test_network_failure_raises_breach_check_error(mock_urlopen):
    import urllib.error
    mock_urlopen.side_effect = urllib.error.URLError("no connection")

    try:
        check_password_breach("anything")
        assert False, "Expected BreachCheckError"
    except BreachCheckError:
        pass
