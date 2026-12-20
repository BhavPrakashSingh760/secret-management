"""Azure provider modules."""

from sre_secret_manager.providers.azure.discovery import AzureDiscoveryService
from sre_secret_manager.providers.azure.keyvault import AzureKeyVaultProvider

__all__ = ["AzureDiscoveryService", "AzureKeyVaultProvider"]
