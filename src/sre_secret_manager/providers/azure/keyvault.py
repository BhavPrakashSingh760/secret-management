"""Azure Key Vault provider adapter."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime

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
    ProviderWriteError,
    SecretNotFoundError,
)
from sre_secret_manager.core.models import CloudProvider, SecretMetadata, SecretVersionInfo
from sre_secret_manager.core.validation import parse_and_validate_json_document
from sre_secret_manager.providers.base import BaseSecretProvider
from sre_secret_manager.security.redaction import SafeSecretPayload

logger = logging.getLogger("sre_secret_manager.providers.azure")


class AzureKeyVaultProvider(BaseSecretProvider):
    """Adapter for Azure Key Vault using azure-keyvault-secrets SDK."""

    def __init__(
        self,
        vault_url: str,
        client: SecretClient | None = None,
    ) -> None:
        self.vault_url = vault_url.rstrip("/")
        if client:
            self._client = client
        else:
            credential = DefaultAzureCredential()
            self._client = SecretClient(vault_url=self.vault_url, credential=credential)

    @property
    def provider_type(self) -> CloudProvider:
        return CloudProvider.AZURE

    def _normalize_name(self, secret_id: str) -> str:
        """Convert path-like or standard identifier to valid Key Vault secret name."""
        return secret_id.replace("/", "-").replace("_", "-")

    def _is_auth_error(self, e: Exception) -> bool:
        resp = getattr(e, "response", None)
        status = getattr(e, "status_code", None) or (getattr(resp, "status_code", None) if resp else None)
        if status in (401, 403) or "403" in str(e) or "401" in str(e) or "forbidden" in str(e).lower():
            return True
        return False

    def list_secrets(self, prefix: str | None = None, max_results: int | None = None) -> list[SecretMetadata]:
        if max_results is not None and max_results <= 0:
            return []
        try:
            results: list[SecretMetadata] = []
            count = 0
            for item in self._client.list_properties_of_secrets():
                name = item.name or ""
                if prefix and not name.lower().startswith(prefix.lower()):
                    continue
                updated_on = item.updated_on or item.created_on
                if updated_on and isinstance(updated_on, datetime) and updated_on.tzinfo is None:
                    updated_on = updated_on.replace(tzinfo=UTC)

                results.append(
                    SecretMetadata(
                        secret_id=name,
                        provider=CloudProvider.AZURE,
                        exists=True,
                        version_id=item.version,
                        created_date=updated_on,
                        tags=item.tags or {},
                        content_type=item.content_type,
                    )
                )
                count += 1
                if max_results is not None and count >= max_results:
                    break
            return results
        except ClientAuthenticationError as e:
            raise ProviderAuthenticationError("Azure Key Vault authentication failed") from e
        except HttpResponseError as e:
            if self._is_auth_error(e):
                raise ProviderAuthorizationError("Access denied listing Azure Key Vault secrets") from e
            raise ProviderReadError(f"Error listing Azure Key Vault secrets: {e}") from e

    def get_metadata(self, secret_id: str) -> SecretMetadata:
        norm_name = self._normalize_name(secret_id)
        try:
            # SecretClient has get_secret_properties or get_secret
            if hasattr(self._client, "get_secret_properties"):
                props = self._client.get_secret_properties(norm_name)
            else:
                props = self._client.get_secret(norm_name).properties

            updated_on = props.updated_on or props.created_on
            if updated_on and isinstance(updated_on, datetime) and updated_on.tzinfo is None:
                updated_on = updated_on.replace(tzinfo=UTC)

            return SecretMetadata(
                secret_id=secret_id,
                provider=CloudProvider.AZURE,
                exists=True,
                version_id=props.version,
                created_date=updated_on,
                tags=props.tags or {},
                content_type=props.content_type,
                key_count=0,
            )
        except ResourceNotFoundError:
            return SecretMetadata(
                secret_id=secret_id,
                provider=CloudProvider.AZURE,
                exists=False,
            )
        except ClientAuthenticationError as e:
            raise ProviderAuthenticationError("Azure Key Vault authentication failed") from e
        except HttpResponseError as e:
            if self._is_auth_error(e):
                raise ProviderAuthorizationError(f"Access denied accessing Azure Key Vault secret '{secret_id}'") from e
            raise ProviderReadError(f"Error retrieving metadata for Azure Key Vault secret '{secret_id}'") from e

    def get_secret(self, secret_id: str) -> tuple[SafeSecretPayload, SecretMetadata]:
        norm_name = self._normalize_name(secret_id)
        try:
            secret = self._client.get_secret(norm_name)
            secret_str = secret.value or ""
            parsed_json = parse_and_validate_json_document(secret_str)

            updated_on = secret.properties.updated_on or secret.properties.created_on
            if updated_on and isinstance(updated_on, datetime) and updated_on.tzinfo is None:
                updated_on = updated_on.replace(tzinfo=UTC)

            metadata = SecretMetadata(
                secret_id=secret_id,
                provider=CloudProvider.AZURE,
                exists=True,
                version_id=secret.properties.version,
                created_date=updated_on,
                tags=secret.properties.tags or {},
                content_type=secret.properties.content_type,
                key_count=len(parsed_json),
            )
            return SafeSecretPayload(parsed_json), metadata
        except ResourceNotFoundError as e:
            raise SecretNotFoundError(f"Azure Key Vault secret '{secret_id}' was not found") from e
        except ClientAuthenticationError as e:
            raise ProviderAuthenticationError("Azure Key Vault authentication failed") from e
        except HttpResponseError as e:
            if self._is_auth_error(e):
                raise ProviderAuthorizationError(f"Access denied reading Azure Key Vault secret '{secret_id}'") from e
            raise ProviderReadError(f"Failed to read Azure Key Vault secret '{secret_id}'") from e

    def get_secret_version(self, secret_id: str, version_id: str) -> tuple[SafeSecretPayload, SecretMetadata]:
        norm_name = self._normalize_name(secret_id)
        try:
            secret = self._client.get_secret(norm_name, version=version_id)
            secret_str = secret.value or ""
            parsed_json = parse_and_validate_json_document(secret_str)

            updated_on = secret.properties.updated_on or secret.properties.created_on
            if updated_on and isinstance(updated_on, datetime) and updated_on.tzinfo is None:
                updated_on = updated_on.replace(tzinfo=UTC)

            metadata = SecretMetadata(
                secret_id=secret_id,
                provider=CloudProvider.AZURE,
                exists=True,
                version_id=secret.properties.version,
                created_date=updated_on,
                tags=secret.properties.tags or {},
                content_type=secret.properties.content_type,
                key_count=len(parsed_json),
            )
            return SafeSecretPayload(parsed_json), metadata
        except ResourceNotFoundError as e:
            raise SecretNotFoundError(
                f"Azure Key Vault secret '{secret_id}' version '{version_id}' was not found"
            ) from e
        except HttpResponseError as e:
            raise ProviderReadError(
                f"Failed to read Azure Key Vault secret '{secret_id}' version '{version_id}'"
            ) from e

    def list_secret_versions(self, secret_id: str) -> list[SecretVersionInfo]:
        norm_name = self._normalize_name(secret_id)
        try:
            current_meta = self.get_metadata(secret_id)
            current_vid = current_meta.version_id if current_meta.exists else None

            versions: list[SecretVersionInfo] = []
            for item in self._client.list_properties_of_secret_versions(norm_name):
                vid = item.version or ""
                created = item.updated_on or item.created_on
                if created and isinstance(created, datetime) and created.tzinfo is None:
                    created = created.replace(tzinfo=UTC)
                is_curr = bool(current_vid and vid == current_vid)
                versions.append(
                    SecretVersionInfo(
                        version_id=vid,
                        created_date=created,
                        staging_labels=["CURRENT"] if is_curr else [],
                        is_current=is_curr,
                    )
                )
            versions.sort(
                key=lambda v: v.created_date or datetime.min.replace(tzinfo=UTC),
                reverse=True,
            )
            return versions
        except ResourceNotFoundError as e:
            raise SecretNotFoundError(f"Azure Key Vault secret '{secret_id}' was not found") from e
        except ClientAuthenticationError as e:
            raise ProviderAuthenticationError("Azure Key Vault authentication failed") from e
        except HttpResponseError as e:
            if self._is_auth_error(e):
                raise ProviderAuthorizationError(
                    f"Access denied listing versions for Azure Key Vault secret '{secret_id}'"
                ) from e
            raise ProviderReadError(f"Failed to list versions for Azure Key Vault secret '{secret_id}': {e}") from e

    def create_secret(
        self,
        secret_id: str,
        payload: SafeSecretPayload,
        tags: dict[str, str] | None = None,
    ) -> SecretMetadata:
        norm_name = self._normalize_name(secret_id)
        try:
            raw_dict = payload.get_raw_data_unmasked_for_cloud_write()
            json_str = json.dumps(raw_dict, indent=2)

            secret = self._client.set_secret(
                name=norm_name,
                value=json_str,
                content_type="application/json",
                tags=tags or {},
            )
            return SecretMetadata(
                secret_id=secret_id,
                provider=CloudProvider.AZURE,
                exists=True,
                version_id=secret.properties.version,
                created_date=datetime.now(UTC),
                content_type="application/json",
                key_count=payload.key_count(),
            )
        except HttpResponseError as e:
            if self._is_auth_error(e):
                raise ProviderAuthorizationError(f"Access denied creating Azure Key Vault secret '{secret_id}'") from e
            raise ProviderWriteError(f"Failed to create Azure Key Vault secret '{secret_id}'") from e

    def update_secret(
        self,
        secret_id: str,
        payload: SafeSecretPayload,
    ) -> SecretMetadata:
        norm_name = self._normalize_name(secret_id)
        try:
            raw_dict = payload.get_raw_data_unmasked_for_cloud_write()
            json_str = json.dumps(raw_dict, indent=2)

            secret = self._client.set_secret(
                name=norm_name,
                value=json_str,
                content_type="application/json",
            )
            return SecretMetadata(
                secret_id=secret_id,
                provider=CloudProvider.AZURE,
                exists=True,
                version_id=secret.properties.version,
                created_date=datetime.now(UTC),
                content_type="application/json",
                key_count=payload.key_count(),
            )
        except HttpResponseError as e:
            if self._is_auth_error(e):
                raise ProviderAuthorizationError(f"Access denied updating Azure Key Vault secret '{secret_id}'") from e
            raise ProviderWriteError(f"Failed to update Azure Key Vault secret '{secret_id}'") from e

    def refresh_secret_version(self, secret_id: str) -> SecretMetadata:
        norm_name = self._normalize_name(secret_id)
        try:
            current = self._client.get_secret(norm_name)
            props = current.properties
            secret = self._client.set_secret(
                name=norm_name,
                value=current.value or "",
                content_type=props.content_type,
                tags=props.tags,
                enabled=props.enabled,
                not_before=props.not_before,
                expires_on=props.expires_on,
            )
            return SecretMetadata(
                secret_id=secret_id,
                provider=CloudProvider.AZURE,
                exists=True,
                version_id=secret.properties.version,
                created_date=datetime.now(UTC),
                content_type=props.content_type,
            )
        except ResourceNotFoundError as e:
            raise SecretNotFoundError(f"Azure Key Vault secret '{secret_id}' was not found") from e
        except ClientAuthenticationError as e:
            raise ProviderAuthenticationError("Azure Key Vault authentication failed") from e
        except HttpResponseError as e:
            if self._is_auth_error(e):
                raise ProviderAuthorizationError(f"Access denied refreshing Azure Key Vault secret '{secret_id}'") from e
            raise ProviderWriteError(f"Failed to refresh Azure Key Vault secret '{secret_id}'") from e

    def rollback_secret_to_version(
        self,
        secret_id: str,
        target_version_id: str,
    ) -> SecretMetadata:
        payload, _ = self.get_secret_version(secret_id, target_version_id)
        return self.update_secret(secret_id, payload)
