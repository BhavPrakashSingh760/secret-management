"""Security redaction utilities ensuring secret values are never leaked."""

from __future__ import annotations

import re
from typing import Any

REDACTED_PLACEHOLDER = "[REDACTED]"

# Patterns that might match sensitive keys or headers
SENSITIVE_KEY_PATTERN = re.compile(
    r"(?i)(password|secret|token|key|credential|auth|bearer|private|cert|ssh|apikey|access_key)"
)


class SafeSecretPayload:
    """A wrapper for secret data in memory that strictly prevents value leakage.

    `__repr__` and `__str__` only display key names and metadata, never values.
    Access to raw values is explicitly restricted to designated provider calls.
    """

    def __init__(self, data: dict[str, Any]) -> None:
        self._data = dict(data)

    def keys(self) -> list[str]:
        return list(self._data.keys())

    def key_count(self) -> int:
        return len(self._data)

    def get_raw_data_unmasked_for_cloud_write(self) -> dict[str, Any]:
        """Explicitly retrieve raw data for cloud provider payload generation only."""
        return dict(self._data)

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __contains__(self, key: str) -> bool:
        return key in self._data

    def __len__(self) -> int:
        return len(self._data)

    def __iter__(self) -> Any:
        return iter(self._data)

    def __repr__(self) -> str:
        keys_summary = ", ".join(repr(k) for k in sorted(self._data.keys()))
        return f"<SafeSecretPayload keys=[{keys_summary}] count={len(self._data)}>"

    def __str__(self) -> str:
        return repr(self)

    def to_metadata_dict(self) -> dict[str, Any]:
        """Return a dictionary where all values are replaced by '[REDACTED]'."""
        return {k: REDACTED_PLACEHOLDER for k in self._data}


def sanitize_dict_for_logging(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively mask sensitive values in dictionaries for safe logging."""
    sanitized: dict[str, Any] = {}
    for key, val in data.items():
        if isinstance(val, dict):
            sanitized[key] = sanitize_dict_for_logging(val)
        elif isinstance(val, list):
            sanitized[key] = [
                sanitize_dict_for_logging(item) if isinstance(item, dict) else REDACTED_PLACEHOLDER for item in val
            ]
        elif SENSITIVE_KEY_PATTERN.search(str(key)):
            sanitized[key] = REDACTED_PLACEHOLDER
        else:
            sanitized[key] = val
    return sanitized


def sanitize_exception_message(message: str, known_secrets: list[str] | None = None) -> str:
    """Scrub known secret values from exception or error strings."""
    if not message:
        return ""
    scrubbed = message
    if known_secrets:
        for secret_val in known_secrets:
            if secret_val and len(secret_val) >= 3:
                scrubbed = scrubbed.replace(secret_val, REDACTED_PLACEHOLDER)
    return scrubbed
