"""Unit tests for the SecretWorkflowEngine."""

from __future__ import annotations

import random
from unittest.mock import MagicMock

import pytest

from sre_secret_manager.core.exceptions import (
    MalformedSecretJSONError,
    SecretCreationDisallowedError,
    SecretNotFoundError,
)
from sre_secret_manager.core.models import (
    CloudProvider,
    OperationState,
    PolicyConfig,
    SecretMetadata,
)
from sre_secret_manager.core.workflow import SecretWorkflowEngine
from sre_secret_manager.security.redaction import SafeSecretPayload


def test_workflow_update_existing_secret_success() -> None:
    mock_provider = MagicMock()
    mock_provider.provider_type = CloudProvider.AWS
    mock_provider.get_secret.return_value = (
        SafeSecretPayload({"user": "app", "password": "old_password"}),
        SecretMetadata(secret_id="db/creds", provider=CloudProvider.AWS, version_id="v1"),
    )
    mock_provider.update_secret.return_value = SecretMetadata(
        secret_id="db/creds", provider=CloudProvider.AWS, version_id="v2", key_count=2
    )

    engine = SecretWorkflowEngine()
    result = engine.execute_update(
        provider=mock_provider,
        secret_id="db/creds",
        updates={"password": "new_password"},
        environment="nonprod",
    )

    assert result.state == OperationState.COMPLETED
    assert result.previous_version_id == "v1"
    assert result.new_version_id == "v2"
    assert result.updated_keys == ["password"]
    assert result.total_keys == 2
    mock_provider.update_secret.assert_called_once()


def test_workflow_noop_update_skips_cloud_write() -> None:
    mock_provider = MagicMock()
    mock_provider.provider_type = CloudProvider.AWS
    mock_provider.get_secret.return_value = (
        SafeSecretPayload({"user": "app", "password": "current_password"}),
        SecretMetadata(secret_id="db/creds", provider=CloudProvider.AWS, version_id="v1"),
    )

    engine = SecretWorkflowEngine()
    result = engine.execute_update(
        provider=mock_provider,
        secret_id="db/creds",
        updates={"password": "current_password"},
        environment="nonprod",
    )

    assert result.is_noop is True
    assert result.state == OperationState.COMPLETED
    mock_provider.update_secret.assert_not_called()
    mock_provider.create_secret.assert_not_called()


def test_workflow_create_missing_disallowed_in_prod() -> None:
    mock_provider = MagicMock()
    mock_provider.provider_type = CloudProvider.AWS
    mock_provider.get_secret.side_effect = SecretNotFoundError("Missing")

    policy = PolicyConfig(allow_create_if_missing={"nonprod": True, "prod": False})
    engine = SecretWorkflowEngine(policy=policy)

    with pytest.raises(SecretCreationDisallowedError, match="creation is disallowed"):
        engine.execute_update(
            provider=mock_provider,
            secret_id="prod/db",
            updates={"password": "val"},
            environment="prod",
        )


def test_workflow_create_missing_allowed_in_nonprod() -> None:
    mock_provider = MagicMock()
    mock_provider.provider_type = CloudProvider.AWS
    mock_provider.get_secret.side_effect = SecretNotFoundError("Missing")
    mock_provider.create_secret.return_value = SecretMetadata(
        secret_id="nonprod/db", provider=CloudProvider.AWS, version_id="v-created", key_count=1
    )

    policy = PolicyConfig(allow_create_if_missing={"nonprod": True, "prod": False})
    engine = SecretWorkflowEngine(policy=policy)

    result = engine.execute_update(
        provider=mock_provider,
        secret_id="nonprod/db",
        updates={"password": "val"},
        environment="nonprod",
    )

    assert result.state == OperationState.COMPLETED
    assert result.new_version_id == "v-created"
    mock_provider.create_secret.assert_called_once()


def test_workflow_preview_does_not_call_write() -> None:
    mock_provider = MagicMock()
    mock_provider.provider_type = CloudProvider.AWS
    mock_provider.get_secret.return_value = (
        SafeSecretPayload({"user": "app", "password": "old_val"}),
        SecretMetadata(secret_id="db/creds", provider=CloudProvider.AWS, version_id="v1"),
    )

    engine = SecretWorkflowEngine()
    result = engine.execute_preview(
        provider=mock_provider,
        secret_id="db/creds",
        updates={"password": "new_val"},
    )

    assert result.dry_run is True
    assert result.updated_keys == ["password"]
    mock_provider.update_secret.assert_not_called()
    mock_provider.create_secret.assert_not_called()


def test_workflow_rollback_success() -> None:
    mock_provider = MagicMock()
    mock_provider.provider_type = CloudProvider.AZURE
    mock_provider.get_metadata.return_value = SecretMetadata(
        secret_id="api-keys", provider=CloudProvider.AZURE, version_id="ver-current", exists=True
    )
    mock_provider.rollback_secret_to_version.return_value = SecretMetadata(
        secret_id="api-keys",
        provider=CloudProvider.AZURE,
        version_id="ver-rolled-back",
        key_count=2,
    )

    engine = SecretWorkflowEngine()
    result = engine.execute_rollback(
        provider=mock_provider,
        secret_id="api-keys",
        target_version_id="ver-target-history",
    )

    assert result.state == OperationState.COMPLETED
    assert result.new_version_id == "ver-rolled-back"
    mock_provider.rollback_secret_to_version.assert_called_once_with("api-keys", "ver-target-history")


def test_bulk_add_key_adds_skips_and_reports_failures() -> None:
    mock_provider = MagicMock()
    mock_provider.provider_type = CloudProvider.AWS
    mock_provider.list_secrets.return_value = [
        SecretMetadata(secret_id=s, provider=CloudProvider.AWS) for s in ("a", "b", "c", "d")
    ]

    def _get(secret_id: str):  # type: ignore[no-untyped-def]
        if secret_id == "c":
            raise ValueError("not json")
        if secret_id == "d":
            raise MalformedSecretJSONError("Secret document must be a JSON object (key-value dictionary), got list")
        data = {"NEW": "x"} if secret_id == "b" else {"user": "app"}
        return SafeSecretPayload(data), SecretMetadata(secret_id=secret_id, provider=CloudProvider.AWS, version_id="v1")

    mock_provider.get_secret.side_effect = _get
    mock_provider.update_secret.return_value = SecretMetadata(
        secret_id="a", provider=CloudProvider.AWS, version_id="v2", key_count=2
    )

    result = SecretWorkflowEngine().execute_bulk_add_key(provider=mock_provider, key="NEW", value="val")

    assert {i.secret_id: i.status for i in result.items} == {
        "a": "added",
        "b": "skipped_exists",
        "c": "failed",
        "d": "skipped_unsupported",
    }
    assert (result.total, result.added, result.skipped, result.failed) == (4, 1, 2, 1)
    mock_provider.update_secret.assert_called_once()


def test_bulk_add_key_respects_max_secrets_delay_and_batch_id(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("sre_secret_manager.core.workflow.time.sleep", sleeps.append)

    mock_provider = MagicMock()
    mock_provider.provider_type = CloudProvider.AWS
    mock_provider.list_secrets.return_value = [
        SecretMetadata(secret_id=s, provider=CloudProvider.AWS) for s in ("a", "b", "c")
    ]
    mock_provider.get_secret.side_effect = lambda sid: (
        SafeSecretPayload({"user": "app"}),
        SecretMetadata(secret_id=sid, provider=CloudProvider.AWS, version_id="v1"),
    )
    mock_provider.update_secret.return_value = SecretMetadata(
        secret_id="a", provider=CloudProvider.AWS, version_id="v2", key_count=2
    )

    result = SecretWorkflowEngine().execute_bulk_add_key(
        provider=mock_provider, key="NEW", value="val", delay_seconds=2.0, max_secrets=2
    )

    assert (result.added, result.deferred) == (2, 1)
    assert [i.status for i in result.items] == ["added", "added", "deferred"]
    assert sleeps == [2.0]
    assert result.batch_id
    assert mock_provider.update_secret.call_count == 2


def test_bulk_add_key_default_10s_sleep_and_shuffling(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("sre_secret_manager.core.workflow.time.sleep", sleeps.append)

    shuffled_lists: list[list[Any]] = []
    orig_shuffle = random.shuffle

    def _mock_shuffle(lst: list[Any]) -> None:
        shuffled_lists.append(list(lst))
        orig_shuffle(lst)

    monkeypatch.setattr("sre_secret_manager.core.workflow.random.shuffle", _mock_shuffle)

    mock_provider = MagicMock()
    mock_provider.provider_type = CloudProvider.AWS
    mock_provider.list_secrets.return_value = [
        SecretMetadata(secret_id=s, provider=CloudProvider.AWS) for s in ("sec1", "sec2")
    ]
    mock_provider.get_secret.side_effect = lambda sid: (
        SafeSecretPayload({"existing_key": "existing_val"}),
        SecretMetadata(secret_id=sid, provider=CloudProvider.AWS, version_id="v1"),
    )
    mock_provider.update_secret.side_effect = lambda sid, payload: SecretMetadata(
        secret_id=sid, provider=CloudProvider.AWS, version_id=f"v-{sid}", key_count=2
    )

    result = SecretWorkflowEngine().execute_bulk_add_key(
        provider=mock_provider, key="NEW_KEY", value="new_val"
    )

    assert len(shuffled_lists) == 1
    assert result.added == 2
    assert sleeps == [10.0]


def test_bulk_refresh_writes_new_version_for_every_secret_and_reports_failures() -> None:
    mock_provider = MagicMock()
    mock_provider.provider_type = CloudProvider.AWS
    mock_provider.list_secrets.return_value = [
        SecretMetadata(secret_id=s, provider=CloudProvider.AWS) for s in ("obj", "list", "bad", "extra")
    ]
    mock_provider.get_metadata.return_value = SecretMetadata(
        secret_id="x", provider=CloudProvider.AWS, version_id="v1"
    )

    def _refresh(secret_id: str) -> SecretMetadata:
        if secret_id == "bad":
            raise ValueError("boom")
        return SecretMetadata(secret_id=secret_id, provider=CloudProvider.AWS, version_id=f"v2-{secret_id}")

    mock_provider.refresh_secret_version.side_effect = _refresh

    result = SecretWorkflowEngine().execute_bulk_refresh(
        provider=mock_provider, delay_seconds=0, max_secrets=3, shuffle=False
    )

    assert {i.secret_id: i.status for i in result.items} == {
        "obj": "refreshed",
        "list": "refreshed",
        "bad": "failed",
        "extra": "deferred",
    }
    assert (result.total, result.added, result.failed, result.deferred) == (4, 2, 1, 1)
    mock_provider.update_secret.assert_not_called()


def test_bulk_refresh_dry_run_does_not_write() -> None:
    mock_provider = MagicMock()
    mock_provider.provider_type = CloudProvider.AWS
    mock_provider.list_secrets.return_value = [SecretMetadata(secret_id="a", provider=CloudProvider.AWS)]

    result = SecretWorkflowEngine().execute_bulk_refresh(provider=mock_provider, dry_run=True)

    assert [i.status for i in result.items] == ["would_refresh"]
    mock_provider.refresh_secret_version.assert_not_called()
