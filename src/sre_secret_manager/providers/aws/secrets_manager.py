"""AWS Secrets Manager provider adapter."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

import boto3
from botocore.exceptions import ClientError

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

logger = logging.getLogger("sre_secret_manager.providers.aws")


class AWSSecretsManagerProvider(BaseSecretProvider):
    """Adapter for AWS Secrets Manager using boto3."""

    def __init__(
        self,
        region_name: str | None = None,
        client: Any | None = None,
    ) -> None:
        self.region_name = region_name or "us-east-1"
        self._client = client or boto3.client("secretsmanager", region_name=self.region_name)

    @property
    def provider_type(self) -> CloudProvider:
        return CloudProvider.AWS

    def list_secrets(self, prefix: str | None = None, max_results: int | None = None) -> list[SecretMetadata]:
        if max_results is not None and max_results <= 0:
            return []
        try:
            filters = []
            if prefix:
                filters.append({"Key": "name", "Values": [prefix]})

            results: list[SecretMetadata] = []
            next_token: str | None = None

            while True:
                page_size = 100 if max_results is None else min(max_results - len(results), 100)
                kwargs: dict[str, Any] = {"MaxResults": page_size}
                if filters:
                    kwargs["Filters"] = filters
                if next_token:
                    kwargs["NextToken"] = next_token

                resp = self._client.list_secrets(**kwargs)
                for item in resp.get("SecretList", []):
                    name = item.get("Name", "")
                    tags_dict = {t["Key"]: t["Value"] for t in item.get("Tags", []) if "Key" in t}
                    last_changed = item.get("LastChangedDate") or item.get("CreatedDate")
                    if last_changed and isinstance(last_changed, datetime) and last_changed.tzinfo is None:
                        last_changed = last_changed.replace(tzinfo=UTC)

                    current_vid = None
                    for vid, stages in item.get("SecretVersionsToStages", {}).items():
                        if "AWSCURRENT" in stages:
                            current_vid = vid
                            break

                    results.append(
                        SecretMetadata(
                            secret_id=name,
                            provider=CloudProvider.AWS,
                            exists=True,
                            version_id=current_vid,
                            created_date=last_changed,
                            tags=tags_dict,
                        )
                    )
                    if max_results is not None and len(results) >= max_results:
                        return results

                next_token = resp.get("NextToken")
                if not next_token:
                    break

            return results
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code in ("AccessDeniedException", "UnauthorizedException"):
                raise ProviderAuthorizationError("Access denied listing AWS secrets") from e
            raise ProviderReadError(f"Error listing AWS secrets: {e}") from e

    def get_metadata(self, secret_id: str) -> SecretMetadata:
        try:
            resp = self._client.describe_secret(SecretId=secret_id)
            tags_dict = {t["Key"]: t["Value"] for t in resp.get("Tags", []) if "Key" in t}
            last_changed = resp.get("LastChangedDate") or resp.get("CreatedDate")
            if last_changed and isinstance(last_changed, datetime) and last_changed.tzinfo is None:
                last_changed = last_changed.replace(tzinfo=UTC)

            # Discover current version ID from VersionIdsToStages if present
            current_vid = None
            for vid, stages in resp.get("VersionIdsToStages", {}).items():
                if "AWSCURRENT" in stages:
                    current_vid = vid
                    break

            return SecretMetadata(
                secret_id=secret_id,
                provider=CloudProvider.AWS,
                exists=True,
                version_id=current_vid,
                created_date=last_changed,
                staging_labels=resp.get("VersionIdsToStages", {}).get(current_vid or "", []),
                tags=tags_dict,
                key_count=0,
            )
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "ResourceNotFoundException":
                return SecretMetadata(
                    secret_id=secret_id,
                    provider=CloudProvider.AWS,
                    exists=False,
                )
            if code in ("AccessDeniedException", "UnauthorizedException"):
                raise ProviderAuthorizationError(f"Access denied describing AWS secret '{secret_id}'") from e
            raise ProviderReadError(f"Error reading metadata for AWS secret '{secret_id}'") from e

    def get_secret(self, secret_id: str) -> tuple[SafeSecretPayload, SecretMetadata]:
        try:
            resp = self._client.get_secret_value(SecretId=secret_id)
            secret_str = resp.get("SecretString", "")
            parsed_json = parse_and_validate_json_document(secret_str)
            created_date = resp.get("CreatedDate")
            if created_date and isinstance(created_date, datetime) and created_date.tzinfo is None:
                created_date = created_date.replace(tzinfo=UTC)

            metadata = SecretMetadata(
                secret_id=secret_id,
                provider=CloudProvider.AWS,
                exists=True,
                version_id=resp.get("VersionId"),
                created_date=created_date,
                staging_labels=resp.get("VersionStages", []),
                key_count=len(parsed_json),
            )
            return SafeSecretPayload(parsed_json), metadata
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "ResourceNotFoundException":
                raise SecretNotFoundError(f"AWS secret '{secret_id}' was not found") from e
            if code in ("AccessDeniedException", "UnauthorizedException"):
                raise ProviderAuthorizationError(f"Access denied reading AWS secret '{secret_id}'") from e
            if code == "UnrecognizedClientException":
                raise ProviderAuthenticationError("Invalid AWS credentials") from e
            raise ProviderReadError(f"Failed to read AWS secret '{secret_id}'") from e

    def get_secret_version(self, secret_id: str, version_id: str) -> tuple[SafeSecretPayload, SecretMetadata]:
        try:
            resp = self._client.get_secret_value(SecretId=secret_id, VersionId=version_id)
            secret_str = resp.get("SecretString", "")
            parsed_json = parse_and_validate_json_document(secret_str)
            created_date = resp.get("CreatedDate")
            if created_date and isinstance(created_date, datetime) and created_date.tzinfo is None:
                created_date = created_date.replace(tzinfo=UTC)

            metadata = SecretMetadata(
                secret_id=secret_id,
                provider=CloudProvider.AWS,
                exists=True,
                version_id=resp.get("VersionId"),
                created_date=created_date,
                staging_labels=resp.get("VersionStages", []),
                key_count=len(parsed_json),
            )
            return SafeSecretPayload(parsed_json), metadata
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "ResourceNotFoundException":
                raise SecretNotFoundError(f"AWS secret '{secret_id}' version '{version_id}' was not found") from e
            raise ProviderReadError(f"Failed to read AWS secret '{secret_id}' version '{version_id}'") from e

    def list_secret_versions(self, secret_id: str) -> list[SecretVersionInfo]:
        try:
            resp = self._client.list_secret_version_ids(SecretId=secret_id)
            versions: list[SecretVersionInfo] = []
            for item in resp.get("Versions", []):
                vid = item.get("VersionId", "")
                created = item.get("CreatedDate") or item.get("LastAccessedDate")
                if created and isinstance(created, datetime) and created.tzinfo is None:
                    created = created.replace(tzinfo=UTC)
                stages = item.get("VersionStages", [])
                is_curr = "AWSCURRENT" in stages
                versions.append(
                    SecretVersionInfo(
                        version_id=vid,
                        created_date=created,
                        staging_labels=stages,
                        is_current=is_curr,
                    )
                )
            versions.sort(
                key=lambda v: v.created_date or datetime.min.replace(tzinfo=UTC),
                reverse=True,
            )
            return versions
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "ResourceNotFoundException":
                raise SecretNotFoundError(f"AWS secret '{secret_id}' was not found") from e
            if code in ("AccessDeniedException", "UnauthorizedException"):
                raise ProviderAuthorizationError(f"Access denied listing versions for AWS secret '{secret_id}'") from e
            raise ProviderReadError(f"Failed to list versions for AWS secret '{secret_id}': {e}") from e

    def create_secret(
        self,
        secret_id: str,
        payload: SafeSecretPayload,
        tags: dict[str, str] | None = None,
    ) -> SecretMetadata:
        try:
            raw_dict = payload.get_raw_data_unmasked_for_cloud_write()
            json_str = json.dumps(raw_dict, indent=2)
            tags_list = [{"Key": k, "Value": v} for k, v in (tags or {}).items()]

            kwargs: dict[str, Any] = {
                "Name": secret_id,
                "SecretString": json_str,
            }
            if tags_list:
                kwargs["Tags"] = tags_list

            resp = self._client.create_secret(**kwargs)
            return SecretMetadata(
                secret_id=secret_id,
                provider=CloudProvider.AWS,
                exists=True,
                version_id=resp.get("VersionId"),
                created_date=datetime.now(UTC),
                key_count=payload.key_count(),
            )
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code in ("AccessDeniedException", "UnauthorizedException"):
                raise ProviderAuthorizationError(f"Access denied creating AWS secret '{secret_id}'") from e
            raise ProviderWriteError(f"Failed to create AWS secret '{secret_id}'") from e

    def update_secret(
        self,
        secret_id: str,
        payload: SafeSecretPayload,
    ) -> SecretMetadata:
        try:
            raw_dict = payload.get_raw_data_unmasked_for_cloud_write()
            json_str = json.dumps(raw_dict, indent=2)

            resp = self._client.put_secret_value(
                SecretId=secret_id,
                SecretString=json_str,
            )
            return SecretMetadata(
                secret_id=secret_id,
                provider=CloudProvider.AWS,
                exists=True,
                version_id=resp.get("VersionId"),
                created_date=datetime.now(UTC),
                staging_labels=resp.get("VersionStages", []),
                key_count=payload.key_count(),
            )
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "ResourceNotFoundException":
                raise SecretNotFoundError(f"AWS secret '{secret_id}' not found for update") from e
            if code in ("AccessDeniedException", "UnauthorizedException"):
                raise ProviderAuthorizationError(f"Access denied updating AWS secret '{secret_id}'") from e
            raise ProviderWriteError(f"Failed to update AWS secret '{secret_id}'") from e

    def refresh_secret_version(self, secret_id: str) -> SecretMetadata:
        try:
            current = self._client.get_secret_value(SecretId=secret_id)
            if "SecretString" in current:
                content = {"SecretString": current["SecretString"]}
            else:
                content = {"SecretBinary": current["SecretBinary"]}

            resp = self._client.put_secret_value(SecretId=secret_id, **content)
            return SecretMetadata(
                secret_id=secret_id,
                provider=CloudProvider.AWS,
                exists=True,
                version_id=resp.get("VersionId"),
                created_date=datetime.now(UTC),
                staging_labels=resp.get("VersionStages", []),
            )
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "ResourceNotFoundException":
                raise SecretNotFoundError(f"AWS secret '{secret_id}' was not found") from e
            if code in ("AccessDeniedException", "UnauthorizedException"):
                raise ProviderAuthorizationError(f"Access denied refreshing AWS secret '{secret_id}'") from e
            raise ProviderWriteError(f"Failed to refresh AWS secret '{secret_id}'") from e

    def rollback_secret_to_version(
        self,
        secret_id: str,
        target_version_id: str,
    ) -> SecretMetadata:
        payload, _ = self.get_secret_version(secret_id, target_version_id)
        return self.update_secret(secret_id, payload)
