"""Regression cases for batch-audit findings on quoted Git-index assignments."""
from codeguard.scanners.secret_assignments import _ASSIGNMENT


def test_crlf_quoted_assignment_is_detected():
    source = b'api_key = "abcdefghijklmnop"\r\n'
    matches = list(_ASSIGNMENT.finditer(source))
    assert len(matches) == 1
    assert matches[0].group("value") == b"abcdefghijklmnop"


def test_nul_does_not_prevent_matching_independent_assignment():
    source = b"# binary marker: \x00\nsecret_key='abcdefghijklmnop'\n"
    matches = list(_ASSIGNMENT.finditer(source))
    assert len(matches) == 1
    assert matches[0].group("key") == b"secret_key"
