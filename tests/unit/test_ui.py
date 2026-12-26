"""Unit tests for FastAPI Web Portal endpoints."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from sre_secret_manager.core.exceptions import NonObjectSecretError
from sre_secret_manager.core.models import CloudProvider, SecretMetadata
from sre_secret_manager.security.redaction import SafeSecretPayload
from sre_secret_manager.ui.api import app

client = TestClient(app)


@patch("sre_secret_manager.ui.api.get_provider")
def test_ui_list_secrets_endpoint(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.list_secrets.return_value = [
        SecretMetadata(
            secret_id="test/secret",
            provider=CloudProvider.AWS,
            version_id="v1",
            exists=True,
        )
    ]
    mock_get_provider.return_value = mock_prov

    resp = client.get("/api/secrets?provider=aws&region=us-west-2")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["secret_id"] == "test/secret"


@patch("sre_secret_manager.ui.api.get_provider")
def test_ui_search_secrets_by_key_endpoint(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.search_secrets_by_key.return_value = ["test/secret-1", "test/secret-2"]
    mock_get_provider.return_value = mock_prov

    resp = client.get("/api/secrets/search-by-key?provider=aws&key_name=AUTH_TOKEN&region=us-west-2")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 2
    assert "test/secret-1" in data


@patch("sre_secret_manager.ui.api.get_provider")
def test_ui_search_secrets_by_value_endpoint(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.search_secrets_by_value.return_value = ["test/secret-2"]
    mock_get_provider.return_value = mock_prov

    resp = client.get("/api/secrets/search-by-value?provider=aws&value=my_secret_val&region=us-west-2")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0] == "test/secret-2"


@patch("sre_secret_manager.ui.api.get_provider")
def test_ui_inspect_secret_endpoint(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.provider_type = CloudProvider.AWS
    mock_prov.get_secret.return_value = (
        SafeSecretPayload({"AUTH_TOKEN": "secret_abc", "PORT": 6379}),
        SecretMetadata(secret_id="test/secret", provider=CloudProvider.AWS, version_id="v1"),
    )
    mock_get_provider.return_value = mock_prov

    resp = client.get("/api/secret/inspect?provider=aws&secret_id=test/secret&region=us-west-2")
    assert resp.status_code == 200
    data = resp.json()
    assert data["secret_id"] == "test/secret"
    assert data["existing_keys"] == ["AUTH_TOKEN", "PORT"]
    assert data["values"]["AUTH_TOKEN"] == "secret_abc"


@patch("sre_secret_manager.ui.api.get_provider")
def test_ui_inspect_list_secret_returns_read_only_document(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.provider_type = CloudProvider.AWS
    mock_prov.get_secret.side_effect = NonObjectSecretError("must be a JSON object, got list", ["a", "b"])
    mock_get_provider.return_value = mock_prov

    resp = client.get("/api/secret/inspect?provider=aws&secret_id=test/list&region=us-west-2")
    assert resp.status_code == 200
    data = resp.json()
    assert data["exists"] is True
    assert data["existing_keys"] == []
    assert data["raw_document"] == ["a", "b"]



@patch("sre_secret_manager.ui.api.get_provider")
def test_ui_update_secret_endpoint(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.provider_type = CloudProvider.AWS
    mock_prov.get_secret.return_value = (
        SafeSecretPayload({"AUTH_TOKEN": "old_val"}),
        SecretMetadata(secret_id="test/secret", provider=CloudProvider.AWS, version_id="v1"),
    )
    mock_prov.update_secret.return_value = SecretMetadata(
        secret_id="test/secret", provider=CloudProvider.AWS, version_id="v2", key_count=1
    )
    mock_get_provider.return_value = mock_prov

    resp = client.post(
        "/api/secret/update",
        json={
            "provider": "aws",
            "secret_id": "test/secret",
            "updates": {"AUTH_TOKEN": "new_val"},
            "region": "us-west-2",
            "environment": "nonprod",
            "dry_run": False,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["state"] == "COMPLETED"
    assert data["new_version_id"] == "v2"
    assert "new_val" not in str(data)  # Verifies payload is not leaked


@patch("sre_secret_manager.ui.api.get_provider")
def test_ui_list_secret_versions_endpoint(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.list_secret_versions.return_value = [
        {"version_id": "v-new", "is_current": True, "staging_labels": ["AWSCURRENT"]},
        {"version_id": "v-old", "is_current": False, "staging_labels": ["AWSPREVIOUS"]},
    ]
    mock_get_provider.return_value = mock_prov

    resp = client.get("/api/secret/versions?provider=aws&secret_id=test/secret&region=us-west-2")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 2
    assert data[0]["version_id"] == "v-new"
    assert data[0]["is_current"] is True
    assert data[1]["version_id"] == "v-old"


def test_ui_serves_html_portal() -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    assert "SRE Secret Management Portal" in resp.text
    assert "Discover Secrets" in resp.text
    assert "rollbackVersionSelect" in resp.text
    assert "azureResourceGroup" in resp.text
    assert "azureKeyVault" in resp.text
    assert "azureVaultDetails" in resp.text


@patch("sre_secret_manager.ui.api.azure_discovery")
def test_ui_azure_resource_groups_endpoint(mock_discovery: MagicMock) -> None:
    from sre_secret_manager.core.models import AzureResourceGroup

    mock_discovery.list_resource_groups.return_value = [
        AzureResourceGroup(name="rg-wmio-preprod-01", subscription_id="sub-1", location="eastus")
    ]
    resp = client.get("/api/azure/resource-groups")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["name"] == "rg-wmio-preprod-01"


@patch("sre_secret_manager.ui.api.azure_discovery")
def test_ui_azure_key_vaults_endpoint(mock_discovery: MagicMock) -> None:
    from sre_secret_manager.core.models import AzureKeyVaultInfo

    mock_discovery.list_key_vaults.return_value = [
        AzureKeyVaultInfo(
            name="kv-wmio-preprod-01",
            vault_url="https://kv-wmio-preprod-01.vault.azure.net",
            resource_group="rg-wmio-preprod-01",
        )
    ]
    resp = client.get("/api/azure/key-vaults?resource_group=rg-wmio-preprod-01")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["name"] == "kv-wmio-preprod-01"
    assert data[0]["vault_url"] == "https://kv-wmio-preprod-01.vault.azure.net"


@patch("sre_secret_manager.ui.api.azure_discovery")
def test_ui_azure_validate_vault_endpoint(mock_discovery: MagicMock) -> None:
    from sre_secret_manager.core.models import VaultValidationResult

    mock_discovery.validate_vault_access.return_value = VaultValidationResult(
        valid=True,
        vault_url="https://kv-wmio-preprod-01.vault.azure.net",
        message="Validated successfully",
    )
    resp = client.post(
        "/api/azure/validate-vault",
        json={"vault_url": "https://kv-wmio-preprod-01.vault.azure.net"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["valid"] is True
    assert data["vault_url"] == "https://kv-wmio-preprod-01.vault.azure.net"
