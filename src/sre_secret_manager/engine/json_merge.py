"""Safe shallow JSON merge engine preserving unspecified keys and detecting no-ops."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from sre_secret_manager.core.models import PolicyConfig
from sre_secret_manager.core.validation import validate_key_names, validate_update_values
from sre_secret_manager.security.redaction import SafeSecretPayload


class MergeResult(BaseModel):
    """Result of merging existing secret document with requested updates."""

    updated_keys: list[str] = Field(default_factory=list)
    preserved_keys: list[str] = Field(default_factory=list)
    total_keys: int = 0
    is_noop: bool = False


def safe_shallow_merge(
    existing_document: dict[str, Any] | None,
    requested_updates: dict[str, Any],
    policy: PolicyConfig | None = None,
) -> tuple[SafeSecretPayload, MergeResult]:
    """Execute a shallow top-level merge of requested updates into the existing document.

    Requirements:
    1. Unspecified keys in existing_document are strictly preserved.
    2. Key names and values are validated according to policy.
    3. No-op updates are detected when all requested key-value pairs match existing values.
    4. Resulting payload is wrapped in SafeSecretPayload to avoid leakage in logs/traces.
    """
    effective_policy = policy or PolicyConfig()
    existing = dict(existing_document) if existing_document else {}

    # Validate updates
    validate_key_names(list(requested_updates.keys()), effective_policy)
    validate_update_values(requested_updates)

    updated_keys: list[str] = []
    preserved_keys: list[str] = []

    merged = dict(existing)

    for key, new_val in requested_updates.items():
        if key not in existing or existing[key] != new_val:
            updated_keys.append(key)
        merged[key] = new_val

    for key in existing:
        if key not in requested_updates:
            preserved_keys.append(key)

    is_noop = len(updated_keys) == 0 and len(existing) == len(merged)

    result = MergeResult(
        updated_keys=sorted(updated_keys),
        preserved_keys=sorted(preserved_keys),
        total_keys=len(merged),
        is_noop=is_noop,
    )

    payload = SafeSecretPayload(merged)
    return payload, result
