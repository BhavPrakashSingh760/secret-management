"""Abstract base class for cloud secret providers."""

from __future__ import annotations

import concurrent.futures
from abc import ABC, abstractmethod

from sre_secret_manager.core.models import CloudProvider, SecretMetadata, SecretVersionInfo
from sre_secret_manager.security.redaction import SafeSecretPayload


class BaseSecretProvider(ABC):
    """Common interface for AWS Secrets Manager and Azure Key Vault."""

    @property
    @abstractmethod
    def provider_type(self) -> CloudProvider:
        """Return the cloud provider type (AWS or Azure)."""

    @abstractmethod
    def list_secrets(self, prefix: str | None = None, max_results: int | None = None) -> list[SecretMetadata]:
        """List secrets available in the cloud provider account/vault."""

    @abstractmethod
    def get_metadata(self, secret_id: str) -> SecretMetadata:
        """Fetch secret metadata without loading payload."""

    @abstractmethod
    def get_secret(self, secret_id: str) -> tuple[SafeSecretPayload, SecretMetadata]:
        """Fetch existing secret payload and metadata.

        Raises:
            SecretNotFoundError: if secret is absent.
            MalformedSecretJSONError: if existing secret is not valid JSON.
            ProviderAuthenticationError / ProviderAuthorizationError / ProviderReadError.
        """

    @abstractmethod
    def get_secret_version(self, secret_id: str, version_id: str) -> tuple[SafeSecretPayload, SecretMetadata]:
        """Fetch specific historical version of a secret for rollback/inspection."""

    @abstractmethod
    def list_secret_versions(self, secret_id: str) -> list[SecretVersionInfo]:
        """List historical versions of a secret, ordered from most recent to oldest."""

    @abstractmethod
    def create_secret(
        self,
        secret_id: str,
        payload: SafeSecretPayload,
        tags: dict[str, str] | None = None,
    ) -> SecretMetadata:
        """Create a new secret document in the cloud store."""

    @abstractmethod
    def update_secret(
        self,
        secret_id: str,
        payload: SafeSecretPayload,
    ) -> SecretMetadata:
        """Write a new version of the JSON document in the cloud store."""

    @abstractmethod
    def refresh_secret_version(self, secret_id: str) -> SecretMetadata:
        """Write a new version whose content is byte-identical to the current one.

        Works for any secret content (JSON object, JSON list, plain text) because the raw
        stored value is copied without being parsed.
        """

    @abstractmethod
    def rollback_secret_to_version(
        self,
        secret_id: str,
        target_version_id: str,
    ) -> SecretMetadata:
        """Rollback by creating a new version containing the content of target_version_id."""

    def search_secrets_by_key(
        self,
        key_name: str,
        prefix: str | None = None,
        max_results: int | None = None,
        max_workers: int = 15,
    ) -> list[str]:
        """Find all secret IDs that contain any of the specified JSON key names concurrently.

        ``key_name`` may hold several comma-separated key names (e.g. ``"DB_HOST, DB_PORT"``).
        """
        target_keys = {k.strip().lower() for k in key_name.split(",") if k.strip()}
        if not target_keys:
            return []

        all_meta = self.list_secrets(prefix=prefix, max_results=max_results)
        if not all_meta:
            return []

        def _check_secret(secret_id: str) -> str | None:
            try:
                payload, _ = self.get_secret(secret_id)
                keys = {k.lower() for k in payload.keys()}
                if target_keys & keys:
                    return secret_id
            except Exception:
                pass
            return None

        workers = min(max_workers, len(all_meta))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            results = executor.map(_check_secret, [m.secret_id for m in all_meta])

        return [sid for sid in results if sid is not None]

    def search_secrets_by_value(
        self,
        value: str,
        prefix: str | None = None,
        max_results: int | None = None,
        max_workers: int = 15,
    ) -> list[str]:
        """Find all secret IDs that contain the specified JSON value concurrently."""
        all_meta = self.list_secrets(prefix=prefix, max_results=max_results)
        if not all_meta:
            return []

        target_v = value.strip().lower()

        def _val_matches(val: object) -> bool:
            if isinstance(val, dict):
                return any(_val_matches(nested) for nested in val.values())
            if isinstance(val, (list, tuple, set)):
                return any(_val_matches(item) for item in val)
            return str(val).strip().lower() == target_v

        def _check_secret(secret_id: str) -> str | None:
            try:
                payload, _ = self.get_secret(secret_id)
                raw_data = payload.get_raw_data_unmasked_for_cloud_write()
                if any(_val_matches(v) for v in raw_data.values()):
                    return secret_id
            except Exception:
                pass
            return None

        workers = min(max_workers, len(all_meta))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            results = executor.map(_check_secret, [m.secret_id for m in all_meta])

        return [sid for sid in results if sid is not None]
