"""Unit tests for JSON document validation and safe shallow merge."""

from __future__ import annotations

import pytest

from sre_secret_manager.core.exceptions import (
    InvalidKeyError,
    MalformedSecretJSONError,
    SecretSizeExceededError,
)
from sre_secret_manager.core.models import PolicyConfig
from sre_secret_manager.core.validation import parse_and_validate_json_document
from sre_secret_manager.engine.json_merge import safe_shallow_merge
from sre_secret_manager.security.redaction import SafeSecretPayload


def test_parse_valid_json() -> None:
    doc = '{"username": "app", "port": 3306}'
    parsed = parse_and_validate_json_document(doc)
    assert parsed == {"username": "app", "port": 3306}


def test_parse_empty_or_none() -> None:
    assert parse_and_validate_json_document(None) == {}
    assert parse_and_validate_json_document("") == {}


def test_parse_plain_string_secret() -> None:
    assert parse_and_validate_json_document("my-plain-api-token") == {"value": "my-plain-api-token"}
    assert parse_and_validate_json_document(b"raw-binary-or-text-string") == {"value": "raw-binary-or-text-string"}


def test_parse_malformed_json_raises() -> None:
    with pytest.raises(MalformedSecretJSONError, match="not valid JSON"):
        parse_and_validate_json_document("{invalid-json")


def test_parse_non_object_json_raises() -> None:
    with pytest.raises(MalformedSecretJSONError, match="must be a JSON object"):
        parse_and_validate_json_document('["item1", "item2"]')


def test_parse_size_exceeded_raises() -> None:
    large_doc = '{"k": "' + "x" * 100 + '"}'
    with pytest.raises(SecretSizeExceededError, match="exceeds maximum limit"):
        parse_and_validate_json_document(large_doc, max_size_bytes=50)


def test_safe_shallow_merge_preserves_unspecified_keys() -> None:
    existing = {
        "username": "application",
        "password": "old-value",
        "host": "database.internal",
        "port": "3306",
    }
    updates = {
        "password": "new-value",
        "sslmode": "require",
    }

    payload, result = safe_shallow_merge(existing, updates)

    assert result.updated_keys == ["password", "sslmode"]
    assert result.preserved_keys == ["host", "port", "username"]
    assert result.total_keys == 5
    assert not result.is_noop

    raw = payload.get_raw_data_unmasked_for_cloud_write()
    assert raw["username"] == "application"
    assert raw["password"] == "new-value"
    assert raw["host"] == "database.internal"
    assert raw["port"] == "3306"
    assert raw["sslmode"] == "require"


def test_safe_shallow_merge_detects_noop() -> None:
    existing = {"user": "admin", "token": "xyz"}
    updates = {"token": "xyz"}

    payload, result = safe_shallow_merge(existing, updates)
    assert result.is_noop
    assert result.updated_keys == []
    assert result.total_keys == 2


def test_safe_shallow_merge_rejects_disallowed_keys() -> None:
    existing = {"user": "admin"}
    policy = PolicyConfig(disallowed_key_patterns=[r"^__.*", r".*\s+.*"])

    with pytest.raises(InvalidKeyError, match="violates disallowed naming policy"):
        safe_shallow_merge(existing, {"__internal_dunder": "val"}, policy=policy)

    with pytest.raises(InvalidKeyError, match="violates disallowed naming policy"):
        safe_shallow_merge(existing, {"key with spaces": "val"}, policy=policy)

    with pytest.raises(InvalidKeyError, match="cannot be empty or blank"):
        safe_shallow_merge(existing, {"": "val"}, policy=policy)


def test_safe_shallow_merge_rejects_null_as_deletion() -> None:
    existing = {"user": "admin", "password": "abc"}
    with pytest.raises(InvalidKeyError, match="Explicit null value"):
        safe_shallow_merge(existing, {"password": None})


def test_safe_secret_payload_repr_does_not_leak_values() -> None:
    payload = SafeSecretPayload({"password": "SUPER_SECRET_VALUE", "api_key": "12345"})
    rep = repr(payload)
    st = str(payload)

    assert "SUPER_SECRET_VALUE" not in rep
    assert "12345" not in rep
    assert "password" in rep
    assert "api_key" in rep
    assert "SUPER_SECRET_VALUE" not in st
