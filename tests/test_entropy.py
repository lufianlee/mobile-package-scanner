from __future__ import annotations

from app.analyzer.entropy import is_high_entropy, shannon_entropy


def test_empty_string_entropy_zero():
    assert shannon_entropy("") == 0.0


def test_repeated_char_low_entropy():
    assert shannon_entropy("aaaaaaaaaaaaaaaaaaaaaa") == 0.0


def test_random_string_high_entropy():
    s = "kJ8s9LmZqW2bN4xR7yE1pV3hT6gA0cF5d"
    assert shannon_entropy(s) > 4.0


def test_is_high_entropy_rejects_short():
    assert not is_high_entropy("Aa1Bb2")


def test_is_high_entropy_rejects_strings_with_spaces():
    assert not is_high_entropy("This is a long sentence but not a secret")


def test_is_high_entropy_accepts_random_long():
    s = "kJ8s9LmZqW2bN4xR7yE1pV3hT6gA0cF5d"
    assert is_high_entropy(s)
