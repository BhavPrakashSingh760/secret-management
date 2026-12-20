"""Azure Resource Manager discovery service for Resource Groups and Key Vaults."""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from typing import Any

from azure.core.exceptions import (
    ClientAuthenticationError,
    HttpResponseError,
    ResourceNotFoundError,
)
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient

from sre_secret_manager.core.exceptions import (
    ProviderAuthenticationError,
    ProviderAuthorizationError,
    ProviderReadError,
)
from sre_secret_manager.core.models import (
    AzureKeyVaultInfo,
    AzureResourceGroup,
    VaultValidationResult,
)

logger = logging.getLogger("sre_secret_manager.providers.azure.discovery")

ARM_ENDPOINT = "https://management.azure.com"
ARM_API_VERSION_SUBSCRIPTIONS = "2022-12-01"
ARM_API_VERSION_RESOURCE_GROUPS = "2021-04-01"
ARM_API_VERSION_KEY_VAULTS = "2023-07-01"


class AzureDiscoveryService:
    """Discovers accessible Azure Resource Groups and Key Vaults using Azure Resource Manager APIs."""

    def __init__(self, credential: Any | None = None) -> None:
        self._credential = credential
        self._rg_cache: list[AzureResourceGroup] | None = None
        self._vaults_cache: dict[str, list[AzureKeyVaultInfo]] = {}
        self._subscriptions_cache: list[dict[str, Any]] | None = None

    def _get_credential(self) -> Any:
        if self._credential is None:
            self._credential = DefaultAzureCredential()
        return self._credential

    def _get_arm_token(self) -> str:
        """Obtain an OAuth2 bearer token for Azure Resource Manager."""
        try:
            cred = self._get_credential()
            token_obj = cred.get_token(f"{ARM_ENDPOINT}/.default")
            return str(token_obj.token)
        except ClientAuthenticationError as e:
            raise ProviderAuthenticationError(
                "Azure authentication failed. Ensure you are logged in via 'az login' "
                "or configured with valid credentials."
            ) from e
        except Exception as e:
            raise ProviderAuthenticationError(f"Failed to acquire Azure ARM access token: {e}") from e

    def _arm_request(self, url: str, token: str) -> dict[str, Any]:
        """Perform an HTTP GET request to Azure Resource Manager REST API."""
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "User-Agent": "sre-secret-manager/0.1.0",
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = resp.read().decode("utf-8")
                return json.loads(data) if data else {}
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read().decode("utf-8")
            except Exception:
                pass
            if e.code in (401, 403):
                raise ProviderAuthorizationError(
                    f"Access denied accessing Azure Resource Manager: {e.reason}. {body}"
                ) from e
            raise ProviderReadError(
                f"Azure Resource Manager API request failed with HTTP {e.code}: {e.reason}"
            ) from e
        except urllib.error.URLError as e:
            raise ProviderReadError(f"Network error connecting to Azure Resource Manager: {e.reason}") from e

    def _get_paginated_results(self, initial_url: str, token: str) -> list[dict[str, Any]]:
        """Follow ARM nextLink pagination to collect all items."""
        items: list[dict[str, Any]] = []
        url: str | None = initial_url
        while url:
            data = self._arm_request(url, token)
            page_items = data.get("value", [])
            items.extend(page_items)
            url = data.get("nextLink")
        return items

    def list_subscriptions(self, refresh: bool = False) -> list[dict[str, Any]]:
        """List all accessible Azure subscriptions for the authenticated identity."""
        if not refresh and self._subscriptions_cache is not None:
            return self._subscriptions_cache

        token = self._get_arm_token()
        url = f"{ARM_ENDPOINT}/subscriptions?api-version={ARM_API_VERSION_SUBSCRIPTIONS}"
        subs = self._get_paginated_results(url, token)
        self._subscriptions_cache = subs
        return subs

    def list_resource_groups(self, refresh: bool = False) -> list[AzureResourceGroup]:
        """Discover and retrieve all accessible Azure Resource Groups."""
        if not refresh and self._rg_cache is not None:
            return self._rg_cache

        token = self._get_arm_token()
        subs = self.list_subscriptions(refresh=refresh)
        results: list[AzureResourceGroup] = []
        seen_ids: set[str] = set()

        for sub in subs:
            sub_id = sub.get("subscriptionId")
            if not sub_id:
                continue
            url = f"{ARM_ENDPOINT}/subscriptions/{sub_id}/resourcegroups?api-version={ARM_API_VERSION_RESOURCE_GROUPS}"
            try:
                rg_items = self._get_paginated_results(url, token)
                for item in rg_items:
                    rg_id = item.get("id", "")
                    rg_name = item.get("name", "")
                    if rg_id and rg_id not in seen_ids and rg_name:
                        seen_ids.add(rg_id)
                        results.append(
                            AzureResourceGroup(
                                name=rg_name,
                                subscription_id=sub_id,
                                location=item.get("location", ""),
                                id=rg_id,
                            )
                        )
            except Exception as e:
                logger.warning("Failed to list resource groups for subscription '%s': %s", sub_id, e)

        results.sort(key=lambda rg: rg.name.lower())
        self._rg_cache = results
        return results

    def list_key_vaults(
        self,
        resource_group: str,
        subscription_id: str | None = None,
        refresh: bool = False,
    ) -> list[AzureKeyVaultInfo]:
        """Fetch all Azure Key Vaults belonging to the specified Resource Group."""
        cache_key = f"{subscription_id or 'all'}:{resource_group.lower()}"
        if not refresh and cache_key in self._vaults_cache:
            return self._vaults_cache[cache_key]

        token = self._get_arm_token()
        subs_to_query: list[str] = []

        if subscription_id:
            subs_to_query.append(subscription_id)
        else:
            # Look up subscription from cached resource groups
            if self._rg_cache:
                for rg in self._rg_cache:
                    if rg.name.lower() == resource_group.lower() and rg.subscription_id:
                        subs_to_query.append(rg.subscription_id)
            if not subs_to_query:
                # Query all accessible subscriptions
                for sub in self.list_subscriptions(refresh=refresh):
                    sid = sub.get("subscriptionId")
                    if sid:
                        subs_to_query.append(sid)

        vaults: list[AzureKeyVaultInfo] = []
        seen_vault_ids: set[str] = set()

        for sub_id in subs_to_query:
            url = (
                f"{ARM_ENDPOINT}/subscriptions/{sub_id}/resourceGroups/{resource_group}"
                f"/providers/Microsoft.KeyVault/vaults?api-version={ARM_API_VERSION_KEY_VAULTS}"
            )
            try:
                items = self._get_paginated_results(url, token)
                for item in items:
                    v_id = item.get("id", "")
                    v_name = item.get("name", "")
                    if v_id and v_id not in seen_vault_ids and v_name:
                        seen_vault_ids.add(v_id)
                        props = item.get("properties", {})
                        raw_uri = props.get("vaultUri") or f"https://{v_name}.vault.azure.net"
                        clean_url = raw_uri.rstrip("/")
                        vaults.append(
                            AzureKeyVaultInfo(
                                name=v_name,
                                vault_url=clean_url,
                                resource_group=resource_group,
                                subscription_id=sub_id,
                                location=item.get("location", ""),
                                id=v_id,
                            )
                        )
            except Exception as e:
                logger.warning(
                    "Failed to list Key Vaults in resource group '%s' for subscription '%s': %s",
                    resource_group,
                    sub_id,
                    e,
                )

        vaults.sort(key=lambda kv: kv.name.lower())
        self._vaults_cache[cache_key] = vaults
        return vaults

    def validate_vault_access(self, vault_url: str) -> VaultValidationResult:
        """Validate that the authenticated identity has data plane permissions on the Key Vault."""
        clean_url = vault_url.strip().rstrip("/")
        if not clean_url or not clean_url.startswith("https://"):
            raise ProviderReadError(f"Invalid Key Vault URL '{vault_url}'. Must begin with 'https://'.")

        try:
            client = SecretClient(vault_url=clean_url, credential=self._get_credential())
            # Attempt to read properties of secrets (up to 1 element) to verify data plane read/list
            secret_props = client.list_properties_of_secrets()
            count = 0
            for _ in secret_props:
                count += 1
                if count >= 1:
                    break

            return VaultValidationResult(
                valid=True,
                vault_url=clean_url,
                message=f"Access validated successfully. Key Vault '{clean_url}' is accessible.",
                secret_count=count,
            )
        except ClientAuthenticationError as e:
            raise ProviderAuthenticationError(
                f"Authentication failed connecting to Key Vault '{clean_url}'."
            ) from e
        except ResourceNotFoundError as e:
            raise ProviderReadError(f"Azure Key Vault '{clean_url}' was not found.") from e
        except HttpResponseError as e:
            status = getattr(e, "status_code", None) or getattr(getattr(e, "response", None), "status_code", None)
            if status in (401, 403) or "403" in str(e) or "forbidden" in str(e).lower():
                raise ProviderAuthorizationError(
                    f"Access denied on Key Vault '{clean_url}'. Ensure your Azure identity has "
                    "'Key Vault Secrets User' or 'Get / List' role assignments."
                ) from e
            raise ProviderReadError(f"Error accessing Azure Key Vault '{clean_url}': {e}") from e
        except Exception as e:
            raise ProviderReadError(f"Failed to validate Azure Key Vault '{clean_url}': {e}") from e

    def clear_cache(self) -> None:
        """Clear cached discovery results."""
        self._rg_cache = None
        self._vaults_cache.clear()
        self._subscriptions_cache = None
