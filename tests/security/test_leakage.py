"""Security tests verifying that secret values never leak into logs, CLI outputs, or audit trails."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from typer.testing import CliRunner

from sre_secret_manager.cli.app import app
from sre_secret_manager.core.exceptions import SRESecretError
from sre_secret_manager.core.models import CloudProvider, OperationState, SecretMetadata
from sre_secret_manager.security.audit import AuditEvent
from sre_secret_manager.security.redaction import (
    REDACTED_PLACEHOLDER,
    SafeSecretPayload,
    sanitize_dict_for_logging,
    sanitize_exception_message,
)

runner = CliRunner()

CANARY_SECRET_A = "CANARY_SECRET_VALUE_987654321_ALPHA"
CANARY_SECRET_B = "CANARY_TOKEN_TOP_SECRET_BRAVO_9999"


def test_safe_secret_payload_never_leaks_in_str_or_repr() -> None:
    payload = SafeSecretPayload(
        {
            "password": CANARY_SECRET_A,
            "token": CANARY_SECRET_B,
        }
    )

    assert CANARY_SECRET_A not in str(payload)
    assert CANARY_SECRET_A not in repr(payload)
    assert CANARY_SECRET_B not in str(payload)
    assert CANARY_SECRET_B not in repr(payload)

    # Metadata dict masks all values
    meta_dict = payload.to_metadata_dict()
    assert meta_dict["password"] == REDACTED_PLACEHOLDER
    assert meta_dict["token"] == REDACTED_PLACEHOLDER


def test_audit_event_never_contains_secret_values() -> None:
    event = AuditEvent(
        operation_id="op-test-123",
        actor="sre-engineer@internal",
        provider=CloudProvider.AWS,
        secret_id="prod/db-passwords",
        environment="prod",
        state=OperationState.COMPLETED,
        action="update",
        requested_key_count=2,
        updated_key_names=["password", "ssl_key"],
        previous_version_id="v1",
        new_version_id="v2",
    )

    event_json = event.to_json()
    assert CANARY_SECRET_A not in event_json
    assert CANARY_SECRET_B not in event_json
    assert "password" in event_json
    assert "ssl_key" in event_json


def test_exception_representation_scrubs_secrets() -> None:
    exc = SRESecretError("Operation failed while processing key 'password'")
    assert CANARY_SECRET_A not in str(exc)
    assert CANARY_SECRET_A not in repr(exc)

    scrubbed = sanitize_exception_message(
        f"Failed to write secret with value {CANARY_SECRET_A}",
        known_secrets=[CANARY_SECRET_A],
    )
    assert CANARY_SECRET_A not in scrubbed
    assert REDACTED_PLACEHOLDER in scrubbed


def test_sanitize_dict_for_logging_masks_sensitive_keys() -> None:
    raw_dict = {
        "database_host": "db.internal",
        "db_password": CANARY_SECRET_A,
        "api_token": CANARY_SECRET_B,
        "nested": {"ssh_key": "some_ssh_secret", "normal": "ok"},
    }
    sanitized = sanitize_dict_for_logging(raw_dict)

    assert sanitized["database_host"] == "db.internal"
    assert sanitized["db_password"] == REDACTED_PLACEHOLDER
    assert sanitized["api_token"] == REDACTED_PLACEHOLDER
    assert sanitized["nested"]["ssh_key"] == REDACTED_PLACEHOLDER
    assert sanitized["nested"]["normal"] == "ok"
    assert CANARY_SECRET_A not in json.dumps(sanitized)
    assert CANARY_SECRET_B not in json.dumps(sanitized)


@patch("sre_secret_manager.cli.commands.get_provider")
def test_cli_execution_never_leaks_secret_in_stdout_or_stderr(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.provider_type = CloudProvider.AWS
    mock_prov.get_secret.return_value = (
        SafeSecretPayload({"user": "app", "password": CANARY_SECRET_A}),
        SecretMetadata(secret_id="db/creds", provider=CloudProvider.AWS, version_id="v1"),
    )
    mock_prov.update_secret.return_value = SecretMetadata(
        secret_id="db/creds", provider=CloudProvider.AWS, version_id="v2", key_count=2
    )
    mock_get_provider.return_value = mock_prov

    user_input = f"password\n{CANARY_SECRET_B}\n\n"
    res = runner.invoke(
        app,
        ["update", "--provider", "aws", "--secret", "db/creds", "--yes"],
        input=user_input,
    )

    assert res.exit_code == 0
    assert CANARY_SECRET_A not in res.stdout
    assert CANARY_SECRET_B not in res.stdout
    assert CANARY_SECRET_A not in res.stderr
    assert CANARY_SECRET_B not in res.stderr
