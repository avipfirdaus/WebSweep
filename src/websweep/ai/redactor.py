"""Sensitive data / PII scrubber to comply with safe handling rules."""

from __future__ import annotations

import re

# Indonesian 16-digit NIK pattern (province+regency+district+DDMMYY+serial)
_NIK_RE = re.compile(r"\b[1-9]\d{15}\b")
# Bearer / API key / JWT / secret tokens
_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
)
# Credit/debit card 16-digit groups
_CARD_RE = re.compile(r"\b(?:\d{4}[-\s]){3}\d{4}\b")


def redact_sensitive_text(text: str) -> str:
    """Mask accidentally crawled sensitive PII or secret tokens."""
    if not text:
        return ""
    cleaned = _TOKEN_RE.sub("[REDACTED_TOKEN]", text)
    cleaned = _CARD_RE.sub("[REDACTED_CARD]", cleaned)
    cleaned = _NIK_RE.sub("[REDACTED_NIK]", cleaned)
    return cleaned


def redact_list(items: list[str]) -> list[str]:
    return [redact_sensitive_text(item) for item in items]
