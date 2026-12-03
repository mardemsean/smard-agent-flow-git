"""Tests for Python governance hash surface."""

from src.enforcer import canonical_sha256


# r[verify gov.python.hash]
def test_canonical_sha256_normalizes_crlf() -> None:
    assert canonical_sha256("alpha\r\nbeta\r\n") == canonical_sha256("alpha\nbeta\n")
