"""Unit tests for provider factory."""

from __future__ import annotations

import pytest

from sre_secret_manager.core.exceptions import SRESecretError
from sre_secret_manager.core.models import CloudProvider
from sre_secret_manager.providers.factory import get_provider


def test_get_provider_aws() -> None:
    provider = get_provider("aws", region_name="us-west-2")
    assert provider.provider_type == CloudProvider.AWS


def test_get_provider_azure_requires_vault_url() -> None:
    with pytest.raises(SRESecretError, match="vault_url is required"):
        get_provider("azure")


def test_get_provider_azure_success() -> None:
    provider = get_provider("azure", vault_url="https://my-vault.vault.azure.net")
    assert provider.provider_type == CloudProvider.AZURE


def test_get_provider_unsupported_raises() -> None:
    with pytest.raises(SRESecretError, match="Unsupported provider type"):
        get_provider("gcp")
