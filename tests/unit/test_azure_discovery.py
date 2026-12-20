"""Unit tests for Azure Discovery Service (Resource Groups and Key Vaults)."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest
from azure.core.exceptions import ClientAuthenticationError, HttpResponseError

from sre_secret_manager.core.exceptions import (
    ProviderAuthenticationError,
    ProviderAuthorizationError,
    ProviderReadError,
)
from sre_secret_manager.providers.azure.discovery import AzureDiscoveryService


@pytest.fixture
def mock_credential() -> MagicMock:
    cred = MagicMock()
    token_mock = MagicMock()
    token_mock.token = "mock-bearer-token-12345"
    cred.get_token.return_value = token_mock
    return cred


def test_discovery_service_auth_failure() -> None:
    mock_cred = MagicMock()
    mock_cred.get_token.side_effect = ClientAuthenticationError("Credentials rejected")
    svc = AzureDiscoveryService(credential=mock_cred)

    with pytest.raises(ProviderAuthenticationError) as exc_info:
        svc.list_resource_groups()
    assert "Azure authentication failed" in str(exc_info.value)


@patch("urllib.request.urlopen")
def test_list_resource_groups_with_pagination(mock_urlopen: MagicMock, mock_credential: MagicMock) -> None:
    svc = AzureDiscoveryService(credential=mock_credential)

    # 1st call: subscriptions
    # 2nd call: resource groups page 1 (with nextLink)
    # 3rd call: resource groups page 2
    sub_response = MagicMock()
    sub_response.read.return_value = json.dumps({
        "value": [{"subscriptionId": "sub-123", "displayName": "Prod Subscription"}]
    }).encode("utf-8")
    sub_response.__enter__.return_value = sub_response

    rg_page1 = MagicMock()
    rg_page1.read.return_value = json.dumps({
        "value": [
            {
                "id": "/subscriptions/sub-123/resourceGroups/rg-wmio-preprod-01",
                "name": "rg-wmio-preprod-01",
                "location": "eastus",
            }
        ],
        "nextLink": "https://management.azure.com/subscriptions/sub-123/resourcegroups?page=2",
    }).encode("utf-8")
    rg_page1.__enter__.return_value = rg_page1

    rg_page2 = MagicMock()
    rg_page2.read.return_value = json.dumps({
        "value": [
            {
                "id": "/subscriptions/sub-123/resourceGroups/rg-wmio-prod-01",
                "name": "rg-wmio-prod-01",
                "location": "westus2",
            }
        ]
    }).encode("utf-8")
    rg_page2.__enter__.return_value = rg_page2

    mock_urlopen.side_effect = [sub_response, rg_page1, rg_page2]

    rgs = svc.list_resource_groups()
    assert len(rgs) == 2
    assert rgs[0].name == "rg-wmio-preprod-01"
    assert rgs[0].subscription_id == "sub-123"
    assert rgs[1].name == "rg-wmio-prod-01"

    # Test caching: second call should not invoke urlopen again unless refresh=True
    cached_rgs = svc.list_resource_groups()
    assert len(cached_rgs) == 2
    assert mock_urlopen.call_count == 3


@patch("urllib.request.urlopen")
def test_list_key_vaults_in_resource_group(mock_urlopen: MagicMock, mock_credential: MagicMock) -> None:
    svc = AzureDiscoveryService(credential=mock_credential)

    kv_response = MagicMock()
    kv_response.read.return_value = json.dumps({
        "value": [
            {
                "id": (
                    "/subscriptions/sub-123/resourceGroups/rg-wmio-preprod-01"
                    "/providers/Microsoft.KeyVault/vaults/kv-wmio-preprod-01"
                ),
                "name": "kv-wmio-preprod-01",
                "location": "eastus",
                "properties": {
                    "vaultUri": "https://kv-wmio-preprod-01.vault.azure.net/",
                },
            }
        ]
    }).encode("utf-8")
    kv_response.__enter__.return_value = kv_response

    mock_urlopen.return_value = kv_response

    vaults = svc.list_key_vaults(resource_group="rg-wmio-preprod-01", subscription_id="sub-123")
    assert len(vaults) == 1
    assert vaults[0].name == "kv-wmio-preprod-01"
    assert vaults[0].vault_url == "https://kv-wmio-preprod-01.vault.azure.net"
    assert vaults[0].resource_group == "rg-wmio-preprod-01"


@patch("sre_secret_manager.providers.azure.discovery.SecretClient")
def test_validate_vault_access_success(mock_secret_client_cls: MagicMock, mock_credential: MagicMock) -> None:
    mock_client = MagicMock()
    prop1 = MagicMock()
    prop1.name = "test-secret"
    mock_client.list_properties_of_secrets.return_value = [prop1]
    mock_secret_client_cls.return_value = mock_client

    svc = AzureDiscoveryService(credential=mock_credential)
    result = svc.validate_vault_access("https://kv-wmio-preprod-01.vault.azure.net")

    assert result.valid is True
    assert result.vault_url == "https://kv-wmio-preprod-01.vault.azure.net"
    assert "validated successfully" in result.message.lower()


@patch("sre_secret_manager.providers.azure.discovery.SecretClient")
def test_validate_vault_access_forbidden(mock_secret_client_cls: MagicMock, mock_credential: MagicMock) -> None:
    mock_client = MagicMock()
    error = HttpResponseError("Caller is not authorized to perform action")
    error.status_code = 403
    mock_client.list_properties_of_secrets.side_effect = error
    mock_secret_client_cls.return_value = mock_client

    svc = AzureDiscoveryService(credential=mock_credential)

    with pytest.raises(ProviderAuthorizationError) as exc_info:
        svc.validate_vault_access("https://kv-wmio-preprod-01.vault.azure.net")
    assert "Access denied" in str(exc_info.value)
    assert "Key Vault Secrets User" in str(exc_info.value)


def test_validate_vault_invalid_url(mock_credential: MagicMock) -> None:
    svc = AzureDiscoveryService(credential=mock_credential)
    with pytest.raises(ProviderReadError) as exc_info:
        svc.validate_vault_access("http://insecure-vault.com")
    assert "Must begin with 'https://'" in str(exc_info.value)
