"""Unit tests for Azure Key Vault provider adapter."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest
from azure.core.exceptions import HttpResponseError, ResourceNotFoundError

from sre_secret_manager.core.exceptions import (
    ProviderAuthorizationError,
    SecretNotFoundError,
)
from sre_secret_manager.core.models import CloudProvider
from sre_secret_manager.providers.azure.keyvault import AzureKeyVaultProvider
from sre_secret_manager.security.redaction import SafeSecretPayload


def _make_mock_keyvault_secret(
    name: str,
    value: str,
    version: str = "az-ver-1",
    updated_on: datetime | None = None,
) -> MagicMock:
    secret = MagicMock()
    secret.name = name
    secret.value = value
    secret.properties.version = version
    secret.properties.updated_on = updated_on or datetime(2026, 1, 1, tzinfo=UTC)
    secret.properties.created_on = secret.properties.updated_on
    secret.properties.tags = {"env": "nonprod"}
    secret.properties.content_type = "application/json"
    return secret


def test_azure_list_secrets_success() -> None:
    mock_item1 = MagicMock()
    mock_item1.name = "api-cert"
    mock_item1.version = "az-ver-1"
    mock_item1.updated_on = datetime(2026, 12, 1, tzinfo=UTC)
    mock_item1.tags = {}
    mock_item1.content_type = "application/json"

    mock_item2 = MagicMock()
    mock_item2.name = "common-logs-secret-non-replicate"
    mock_item2.version = "az-ver-2"
    mock_item2.updated_on = datetime(2026, 12, 2, tzinfo=UTC)
    mock_item2.tags = {}
    mock_item2.content_type = "application/json"

    mock_client = MagicMock()
    mock_client.list_properties_of_secrets.return_value = [mock_item1, mock_item2]

    provider = AzureKeyVaultProvider(
        vault_url="https://kv-wmio-preprod-01.vault.azure.net",
        client=mock_client,
    )
    secrets = provider.list_secrets()

    assert len(secrets) == 2
    assert secrets[0].secret_id == "api-cert"
    assert secrets[1].secret_id == "common-logs-secret-non-replicate"


def test_azure_get_secret_success() -> None:
    mock_client = MagicMock()
    mock_client.get_secret.return_value = _make_mock_keyvault_secret(
        name="prod-api-keys",
        value=json.dumps({"api_key": "val123", "region": "eastus"}),
        version="ver-999",
    )

    provider = AzureKeyVaultProvider(
        vault_url="https://test-kv.vault.azure.net",
        client=mock_client,
    )
    payload, meta = provider.get_secret("prod/api-keys")

    assert meta.provider == CloudProvider.AZURE
    assert meta.version_id == "ver-999"
    assert meta.key_count == 2
    raw = payload.get_raw_data_unmasked_for_cloud_write()
    assert raw["api_key"] == "val123"
    assert raw["region"] == "eastus"
    mock_client.get_secret.assert_called_once_with("prod-api-keys")


def test_azure_get_secret_not_found_raises() -> None:
    mock_client = MagicMock()
    mock_client.get_secret.side_effect = ResourceNotFoundError("Secret not found")

    provider = AzureKeyVaultProvider(
        vault_url="https://test-kv.vault.azure.net",
        client=mock_client,
    )
    with pytest.raises(SecretNotFoundError, match="was not found"):
        provider.get_secret("missing-secret")


def test_azure_get_secret_access_denied_raises() -> None:
    mock_client = MagicMock()
    mock_client.get_secret.side_effect = HttpResponseError(message="Forbidden", status_code=403)

    provider = AzureKeyVaultProvider(
        vault_url="https://test-kv.vault.azure.net",
        client=mock_client,
    )
    with pytest.raises(ProviderAuthorizationError, match="Access denied"):
        provider.get_secret("restricted-secret")


def test_azure_create_and_update_secret_success() -> None:
    mock_client = MagicMock()
    mock_client.set_secret.return_value = _make_mock_keyvault_secret(
        name="my-secret",
        value='{"token": "xyz"}',
        version="ver-new",
    )

    provider = AzureKeyVaultProvider(
        vault_url="https://test-kv.vault.azure.net",
        client=mock_client,
    )
    payload = SafeSecretPayload({"token": "xyz"})
    meta = provider.update_secret("my/secret", payload)

    assert meta.version_id == "ver-new"
    mock_client.set_secret.assert_called_once()
    call_kwargs = mock_client.set_secret.call_args[1]
    assert call_kwargs["name"] == "my-secret"
    assert json.loads(call_kwargs["value"]) == {"token": "xyz"}
    assert call_kwargs["content_type"] == "application/json"


def test_azure_rollback_success() -> None:
    mock_client = MagicMock()
    mock_client.get_secret.return_value = _make_mock_keyvault_secret(
        name="my-secret",
        value='{"restored": "azure-data"}',
        version="ver-target",
    )
    mock_client.set_secret.return_value = _make_mock_keyvault_secret(
        name="my-secret",
        value='{"restored": "azure-data"}',
        version="ver-new-active",
    )

    provider = AzureKeyVaultProvider(
        vault_url="https://test-kv.vault.azure.net",
        client=mock_client,
    )
    meta = provider.rollback_secret_to_version("my-secret", "ver-target")

    assert meta.version_id == "ver-new-active"
    mock_client.get_secret.assert_called_once_with("my-secret", version="ver-target")
    mock_client.set_secret.assert_called_once()


def test_azure_get_metadata_success() -> None:
    mock_props = MagicMock()
    mock_props.version = "az-ver-abc"
    mock_props.updated_on = datetime(2026, 1, 1, tzinfo=UTC)
    mock_props.created_on = datetime(2026, 1, 1, tzinfo=UTC)
    mock_props.tags = {"env": "prod"}
    mock_props.content_type = "application/json"

    mock_client = MagicMock()
    mock_client.get_secret_properties.return_value = mock_props

    provider = AzureKeyVaultProvider(
        vault_url="https://test-kv.vault.azure.net",
        client=mock_client,
    )
    meta = provider.get_metadata("my/secret")

    assert meta.exists is True
    assert meta.secret_id == "my/secret"
    assert meta.version_id == "az-ver-abc"


def test_azure_get_metadata_not_found() -> None:
    mock_client = MagicMock()
    mock_client.get_secret_properties.side_effect = ResourceNotFoundError("Secret not found")

    provider = AzureKeyVaultProvider(
        vault_url="https://test-kv.vault.azure.net",
        client=mock_client,
    )
    meta = provider.get_metadata("missing-secret")

    assert meta.exists is False
    assert meta.secret_id == "missing-secret"


def test_azure_search_secrets_by_key() -> None:
    mock_item1 = MagicMock()
    mock_item1.name = "secret-a"
    mock_item1.version = "v1"
    mock_item1.updated_on = datetime(2026, 1, 1, tzinfo=UTC)
    mock_item1.created_on = datetime(2026, 1, 1, tzinfo=UTC)
    mock_item1.tags = {}
    mock_item1.content_type = "application/json"

    mock_item2 = MagicMock()
    mock_item2.name = "secret-b"
    mock_item2.version = "v2"
    mock_item2.updated_on = datetime(2026, 1, 1, tzinfo=UTC)
    mock_item2.created_on = datetime(2026, 1, 1, tzinfo=UTC)
    mock_item2.tags = {}
    mock_item2.content_type = "application/json"

    mock_client = MagicMock()
    mock_client.list_properties_of_secrets.return_value = [mock_item1, mock_item2]

    def _mock_get_secret(name: str, **kwargs: object) -> MagicMock:
        if name == "secret-a":
            return _make_mock_keyvault_secret(name="secret-a", value='{"db_user": "root"}')
        return _make_mock_keyvault_secret(name="secret-b", value='{"app_token": "secret"}')

    mock_client.get_secret.side_effect = _mock_get_secret

    provider = AzureKeyVaultProvider(
        vault_url="https://test-kv.vault.azure.net",
        client=mock_client,
    )
    matches = provider.search_secrets_by_key("app_token")

    assert matches == ["secret-b"]


def test_azure_search_secrets_by_value() -> None:
    mock_item1 = MagicMock()
    mock_item1.name = "secret-a"
    mock_item1.version = "v1"
    mock_item1.updated_on = datetime(2026, 1, 1, tzinfo=UTC)
    mock_item1.created_on = datetime(2026, 1, 1, tzinfo=UTC)
    mock_item1.tags = {}
    mock_item1.content_type = "application/json"

    mock_item2 = MagicMock()
    mock_item2.name = "secret-b"
    mock_item2.version = "v2"
    mock_item2.updated_on = datetime(2026, 1, 1, tzinfo=UTC)
    mock_item2.created_on = datetime(2026, 1, 1, tzinfo=UTC)
    mock_item2.tags = {}
    mock_item2.content_type = "application/json"

    mock_client = MagicMock()
    mock_client.list_properties_of_secrets.return_value = [mock_item1, mock_item2]

    def _mock_get_secret(name: str, **kwargs: object) -> MagicMock:
        if name == "secret-a":
            return _make_mock_keyvault_secret(name="secret-a", value='{"db_user": "root"}')
        return _make_mock_keyvault_secret(name="secret-b", value='{"app_token": "secret"}')

    mock_client.get_secret.side_effect = _mock_get_secret

    provider = AzureKeyVaultProvider(
        vault_url="https://test-kv.vault.azure.net",
        client=mock_client,
    )
    matches = provider.search_secrets_by_value("root")

    assert matches == ["secret-a"]


def test_azure_list_secret_versions_sorted_recent_to_old() -> None:
    mock_v_old = MagicMock()
    mock_v_old.version = "az-v1-old"
    mock_v_old.updated_on = datetime(2025, 6, 1, tzinfo=UTC)
    mock_v_old.created_on = datetime(2025, 6, 1, tzinfo=UTC)

    mock_v_new = MagicMock()
    mock_v_new.version = "az-v2-new"
    mock_v_new.updated_on = datetime(2026, 12, 1, tzinfo=UTC)
    mock_v_new.created_on = datetime(2026, 12, 1, tzinfo=UTC)

    mock_props = MagicMock()
    mock_props.version = "az-v2-new"
    mock_props.updated_on = datetime(2026, 12, 1, tzinfo=UTC)
    mock_props.created_on = datetime(2026, 12, 1, tzinfo=UTC)
    mock_props.tags = {}
    mock_props.content_type = "application/json"

    mock_client = MagicMock()
    mock_client.get_secret_properties.return_value = mock_props
    mock_client.list_properties_of_secret_versions.return_value = [mock_v_old, mock_v_new]

    provider = AzureKeyVaultProvider(
        vault_url="https://test-kv.vault.azure.net",
        client=mock_client,
    )
    versions = provider.list_secret_versions("my-secret")

    assert len(versions) == 2
    assert versions[0].version_id == "az-v2-new"
    assert versions[0].is_current is True
    assert versions[1].version_id == "az-v1-old"
    assert versions[1].is_current is False


def test_azure_list_secrets_fetches_beyond_100() -> None:
    items = []
    for i in range(135):
        item = MagicMock()
        item.name = f"secret-{i}"
        item.version = f"v{i}"
        item.updated_on = datetime(2026, 12, 1, tzinfo=UTC)
        item.created_on = datetime(2026, 12, 1, tzinfo=UTC)
        item.tags = {}
        item.content_type = "application/json"
        items.append(item)

    mock_client = MagicMock()
    mock_client.list_properties_of_secrets.return_value = items

    provider = AzureKeyVaultProvider(
        vault_url="https://test-kv.vault.azure.net",
        client=mock_client,
    )
    secrets = provider.list_secrets()

    assert len(secrets) == 135
    assert secrets[0].secret_id == "secret-0"
    assert secrets[-1].secret_id == "secret-134"
