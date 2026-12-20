"""Provider factory and instantiation."""

from __future__ import annotations

from typing import Any

from sre_secret_manager.core.exceptions import SRESecretError
from sre_secret_manager.core.models import CloudProvider
from sre_secret_manager.providers.aws.secrets_manager import AWSSecretsManagerProvider
from sre_secret_manager.providers.azure.keyvault import AzureKeyVaultProvider
from sre_secret_manager.providers.base import BaseSecretProvider


def get_provider(
    provider_type: CloudProvider | str,
    vault_url: str | None = None,
    region_name: str | None = None,
    aws_client: Any | None = None,
    azure_client: Any | None = None,
) -> BaseSecretProvider:
    """Instantiate the requested secret provider."""
    try:
        p_enum = CloudProvider(str(provider_type).lower())
    except ValueError:
        raise SRESecretError(f"Unsupported provider type: '{provider_type}'") from None

    if p_enum == CloudProvider.AWS:
        return AWSSecretsManagerProvider(region_name=region_name, client=aws_client)
    elif p_enum == CloudProvider.AZURE:
        if not vault_url:
            raise SRESecretError("vault_url is required when using Azure Key Vault provider")
        return AzureKeyVaultProvider(vault_url=vault_url, client=azure_client)
    raise SRESecretError(f"Unsupported provider: {provider_type}")
