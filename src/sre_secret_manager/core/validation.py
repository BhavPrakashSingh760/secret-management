"""JSON document and key validation rules."""

from __future__ import annotations

import json
import re
from typing import Any

from sre_secret_manager.core.exceptions import (
    InvalidKeyError,
    MalformedSecretJSONError,
    NonObjectSecretError,
    SecretSizeExceededError,
)
from sre_secret_manager.core.models import PolicyConfig


def parse_and_validate_json_document(
    raw_content: str | bytes | None,
    max_size_bytes: int = 65536,
) -> dict[str, Any]:
    """Parse and validate a secret JSON string or bytes.

    If the content is a plain scalar text string (not starting with JSON object/array delimiters '{' or '['),
    it is safely wrapped as a single-key dictionary {"value": <content>} so that non-JSON secrets can be
    inspected, searched, and updated without raising parsing errors.

    Raises:
        MalformedSecretJSONError: If content begins with JSON delimiters '{' or '[' but is invalid JSON or an array.
        SecretSizeExceededError: If byte size exceeds maximum allowed.
    """
    if raw_content is None or raw_content == "" or raw_content == b"":
        return {}

    raw_str = raw_content if isinstance(raw_content, str) else raw_content.decode("utf-8", errors="replace")
    byte_len = len(raw_str.encode("utf-8"))
    if byte_len > max_size_bytes:
        raise SecretSizeExceededError(
            f"Secret document size ({byte_len} bytes) exceeds maximum limit ({max_size_bytes} bytes)"
        )

    trimmed = raw_str.strip()
    if not trimmed:
        return {}

    # If the content starts with JSON delimiters '{' or '[', enforce strict JSON parsing
    if trimmed.startswith(("{", "[")):
        try:
            parsed = json.loads(trimmed)
        except Exception as e:
            raise MalformedSecretJSONError(f"Secret content is not valid JSON: {e}") from e

        if not isinstance(parsed, dict):
            raise NonObjectSecretError(
                f"Secret document must be a JSON object (key-value dictionary), got {type(parsed).__name__}",
                parsed,
            )
        return parsed

    # Otherwise, it's a plain string / non-JSON secret (e.g., API token, cert, plain password)
    return {"value": raw_str}


def validate_key_names(keys: list[str], policy: PolicyConfig) -> None:
    """Validate that requested key names conform to policy rules.

    Raises:
        InvalidKeyError: If any key name is empty or matches disallowed patterns.
    """
    for key in keys:
        if not key or not str(key).strip():
            raise InvalidKeyError("Secret key name cannot be empty or blank")

        for pattern in policy.disallowed_key_patterns:
            if re.match(pattern, str(key)):
                raise InvalidKeyError(f"Key name '{key}' violates disallowed naming policy pattern '{pattern}'")


def validate_update_values(updates: dict[str, Any], allow_null: bool = False) -> None:
    """Validate update payload structure and values.

    By default, null values are not treated as deletions and raise an error unless allow_null is True.
    """
    if not isinstance(updates, dict):
        raise MalformedSecretJSONError("Update payload must be a key-value dictionary")

    for key, value in updates.items():
        if value is None and not allow_null:
            raise InvalidKeyError(
                f"Explicit null value for key '{key}' is not allowed in MVP (deletion is out of scope)"
            )
