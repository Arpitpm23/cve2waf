from __future__ import annotations

import pytest

from cve2waf.security import (
    TargetValidationError,
    redact_secrets,
    validate_outbound_url,
)


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/file",
        "file:///etc/passwd",
        "https://user:pass@example.com/",
        "https://",
        "https://metadata.google.internal/latest",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
    ],
)
def test_outbound_urls_are_rejected(url):
    with pytest.raises(TargetValidationError):
        validate_outbound_url(url, allow_private=True)


def test_loopback_is_rejected_when_private_targets_are_disabled():
    with pytest.raises(TargetValidationError, match="private"):
        validate_outbound_url("http://127.0.0.1:8080/", allow_private=False)


def test_loopback_is_allowed_for_local_labs_when_enabled():
    assert (
        validate_outbound_url("http://127.0.0.1:8080/", allow_private=True)
        == "http://127.0.0.1:8080/"
    )


def test_public_url_is_allowed():
    assert (
        validate_outbound_url("https://1.1.1.1/path", allow_private=False)
        == "https://1.1.1.1/path"
    )


def test_redaction_removes_long_secrets_only():
    text = "prefix sk-abcdef suffix ghp_123456"
    redacted = redact_secrets(text, ["sk-abcdef", "ghp_123456"])
    assert "sk-abcdef" not in redacted
    assert "ghp_123456" not in redacted
    assert "***REDACTED***" in redacted

    # Short values are not treated as secrets to avoid mangling ordinary text.
    assert redact_secrets("abc def", ["abc"]) == "abc def"
