import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from strength import analyze_password, calculate_entropy


def test_empty_password_is_very_weak():
    result = analyze_password("")
    assert result.score == 0
    assert result.label == "Very Weak"


def test_common_password_flagged():
    result = analyze_password("password")
    assert "This is one of the most common passwords in the world" in result.issues
    assert result.label in ("Very Weak", "Weak")


def test_short_password_flagged():
    result = analyze_password("ab1!")
    assert any("short" in issue.lower() for issue in result.issues)


def test_strong_password_scores_high():
    result = analyze_password("Tr0ub4dor&3xKpL9!")
    assert result.label in ("Strong", "Very Strong")
    assert not any("common" in i.lower() for i in result.issues)


def test_sequential_pattern_flagged():
    result = analyze_password("abcd1234EFGH!")
    assert any("sequential" in issue.lower() for issue in result.issues)


def test_repeated_chars_flagged():
    result = analyze_password("aaaaBBBB1111!!!!")
    assert any("repeated" in issue.lower() for issue in result.issues)


def test_entropy_increases_with_length():
    short_entropy = calculate_entropy("Ab1!")
    long_entropy = calculate_entropy("Ab1!Ab1!Ab1!")
    assert long_entropy > short_entropy


def test_entropy_increases_with_character_diversity():
    lower_only = calculate_entropy("abcdefgh")
    mixed = calculate_entropy("aB3!cD4@")
    assert mixed > lower_only
