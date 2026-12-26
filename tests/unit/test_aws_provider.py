"""Unit tests for AWS Secrets Manager provider adapter."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from sre_secret_manager.core.exceptions import (
    ProviderAuthorizationError,
    SecretNotFoundError,
)
from sre_secret_manager.core.models import CloudProvider
from sre_secret_manager.providers.aws.secrets_manager import AWSSecretsManagerProvider
from sre_secret_manager.security.redaction import SafeSecretPayload


def _make_client_error(code: str, message: str = "error") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": message}}, "operation")


def test_aws_list_secrets_success() -> None:
    mock_boto = MagicMock()
    mock_boto.list_secrets.return_value = {
        "SecretList": [
            {
                "Name": "TLM/Automation/Credentials",
                "LastChangedDate": datetime(2026, 12, 15, tzinfo=UTC),
                "SecretVersionsToStages": {"v1": ["AWSCURRENT"]},
                "Tags": [{"Key": "env", "Value": "preprod"}],
            },
            {
                "Name": "int-preprod-01-aw-uswest2-int-preprod-01-wmio-01-elasticache-secret",
                "LastChangedDate": datetime(2026, 12, 15, tzinfo=UTC),
                "SecretVersionsToStages": {"v2": ["AWSCURRENT"]},
            },
        ]
    }

    provider = AWSSecretsManagerProvider(client=mock_boto)
    secrets = provider.list_secrets()

    assert len(secrets) == 2
    assert secrets[0].secret_id == "TLM/Automation/Credentials"
    assert secrets[1].secret_id == "int-preprod-01-aw-uswest2-int-preprod-01-wmio-01-elasticache-secret"


def test_aws_get_secret_success() -> None:
    mock_boto = MagicMock()
    mock_boto.get_secret_value.return_value = {
        "SecretString": json.dumps({"username": "app", "password": "secret"}),
        "VersionId": "v123",
        "VersionStages": ["AWSCURRENT"],
        "CreatedDate": datetime(2026, 1, 1, tzinfo=UTC),
    }

    provider = AWSSecretsManagerProvider(client=mock_boto)
    payload, meta = provider.get_secret("prod/db")

    assert meta.provider == CloudProvider.AWS
    assert meta.version_id == "v123"
    assert meta.key_count == 2
    raw = payload.get_raw_data_unmasked_for_cloud_write()
    assert raw["username"] == "app"
    assert raw["password"] == "secret"


def test_aws_get_secret_not_found_raises() -> None:
    mock_boto = MagicMock()
    mock_boto.get_secret_value.side_effect = _make_client_error("ResourceNotFoundException")

    provider = AWSSecretsManagerProvider(client=mock_boto)
    with pytest.raises(SecretNotFoundError, match="was not found"):
        provider.get_secret("nonexistent")


def test_aws_get_secret_access_denied_raises() -> None:
    mock_boto = MagicMock()
    mock_boto.get_secret_value.side_effect = _make_client_error("AccessDeniedException")

    provider = AWSSecretsManagerProvider(client=mock_boto)
    with pytest.raises(ProviderAuthorizationError, match="Access denied"):
        provider.get_secret("locked-secret")


def test_aws_create_secret_success() -> None:
    mock_boto = MagicMock()
    mock_boto.create_secret.return_value = {"VersionId": "v-initial"}

    provider = AWSSecretsManagerProvider(client=mock_boto)
    payload = SafeSecretPayload({"key": "val"})
    meta = provider.create_secret("new/secret", payload, tags={"env": "nonprod"})

    assert meta.version_id == "v-initial"
    assert meta.exists
    mock_boto.create_secret.assert_called_once()
    call_kwargs = mock_boto.create_secret.call_args[1]
    assert call_kwargs["Name"] == "new/secret"
    assert json.loads(call_kwargs["SecretString"]) == {"key": "val"}
    assert call_kwargs["Tags"] == [{"Key": "env", "Value": "nonprod"}]


def test_aws_update_secret_success() -> None:
    mock_boto = MagicMock()
    mock_boto.put_secret_value.return_value = {
        "VersionId": "v-new",
        "VersionStages": ["AWSCURRENT"],
    }

    provider = AWSSecretsManagerProvider(client=mock_boto)
    payload = SafeSecretPayload({"key": "new_val"})
    meta = provider.update_secret("existing/secret", payload)

    assert meta.version_id == "v-new"
    mock_boto.put_secret_value.assert_called_once()
    call_kwargs = mock_boto.put_secret_value.call_args[1]
    assert call_kwargs["SecretId"] == "existing/secret"
    assert json.loads(call_kwargs["SecretString"]) == {"key": "new_val"}


def test_aws_rollback_success() -> None:
    mock_boto = MagicMock()
    mock_boto.get_secret_value.return_value = {
        "SecretString": json.dumps({"restored": "value"}),
        "VersionId": "v-old",
        "VersionStages": [],
    }
    mock_boto.put_secret_value.return_value = {
        "VersionId": "v-rollback-committed",
        "VersionStages": ["AWSCURRENT"],
    }

    provider = AWSSecretsManagerProvider(client=mock_boto)
    meta = provider.rollback_secret_to_version("my-secret", "v-old")

    assert meta.version_id == "v-rollback-committed"
    mock_boto.get_secret_value.assert_called_once_with(SecretId="my-secret", VersionId="v-old")
    mock_boto.put_secret_value.assert_called_once()


def test_aws_get_metadata_success() -> None:
    mock_boto = MagicMock()
    mock_boto.describe_secret.return_value = {
        "Name": "prod/db",
        "LastChangedDate": datetime(2026, 1, 1, tzinfo=UTC),
        "VersionIdsToStages": {"v123": ["AWSCURRENT"]},
        "Tags": [{"Key": "team", "Value": "sre"}],
    }

    provider = AWSSecretsManagerProvider(client=mock_boto)
    meta = provider.get_metadata("prod/db")

    assert meta.exists is True
    assert meta.secret_id == "prod/db"
    assert meta.version_id == "v123"
    assert meta.tags == {"team": "sre"}


def test_aws_get_metadata_not_found() -> None:
    mock_boto = MagicMock()
    mock_boto.describe_secret.side_effect = _make_client_error("ResourceNotFoundException")

    provider = AWSSecretsManagerProvider(client=mock_boto)
    meta = provider.get_metadata("missing/db")

    assert meta.exists is False
    assert meta.secret_id == "missing/db"


def test_aws_get_secret_version_success() -> None:
    mock_boto = MagicMock()
    mock_boto.get_secret_value.return_value = {
        "SecretString": json.dumps({"key": "historical"}),
        "VersionId": "v-hist-1",
        "VersionStages": [],
        "CreatedDate": datetime(2025, 12, 1, tzinfo=UTC),
    }

    provider = AWSSecretsManagerProvider(client=mock_boto)
    payload, meta = provider.get_secret_version("prod/db", "v-hist-1")

    assert meta.version_id == "v-hist-1"
    assert payload.keys() == ["key"]


def test_aws_search_secrets_by_key() -> None:
    mock_boto = MagicMock()
    mock_boto.list_secrets.return_value = {
        "SecretList": [
            {"Name": "secret-1", "SecretVersionsToStages": {"v1": ["AWSCURRENT"]}},
            {"Name": "secret-2", "SecretVersionsToStages": {"v2": ["AWSCURRENT"]}},
        ]
    }

    def _mock_get_secret_value(SecretId: str, **kwargs: object) -> dict[str, object]:
        if SecretId == "secret-1":
            return {"SecretString": json.dumps({"api_token": "abc", "host": "1.2.3.4"}), "VersionId": "v1"}
        return {"SecretString": json.dumps({"db_pass": "xyz"}), "VersionId": "v2"}

    mock_boto.get_secret_value.side_effect = _mock_get_secret_value

    provider = AWSSecretsManagerProvider(client=mock_boto)
    matches = provider.search_secrets_by_key("api_token")

    assert matches == ["secret-1"]


def test_aws_search_secrets_by_multiple_keys() -> None:
    mock_boto = MagicMock()
    mock_boto.list_secrets.return_value = {
        "SecretList": [
            {"Name": "secret-1", "SecretVersionsToStages": {"v1": ["AWSCURRENT"]}},
            {"Name": "secret-2", "SecretVersionsToStages": {"v2": ["AWSCURRENT"]}},
            {"Name": "secret-3", "SecretVersionsToStages": {"v3": ["AWSCURRENT"]}},
        ]
    }

    def _mock_get_secret_value(SecretId: str, **kwargs: object) -> dict[str, object]:
        data = {
            "secret-1": {"api_token": "abc"},
            "secret-2": {"db_pass": "xyz"},
            "secret-3": {"other": "1"},
        }[SecretId]
        return {"SecretString": json.dumps(data), "VersionId": "v"}

    mock_boto.get_secret_value.side_effect = _mock_get_secret_value

    provider = AWSSecretsManagerProvider(client=mock_boto)
    matches = provider.search_secrets_by_key("API_TOKEN, db_pass")

    assert matches == ["secret-1", "secret-2"]


def test_aws_search_secrets_by_value() -> None:
    mock_boto = MagicMock()
    mock_boto.list_secrets.return_value = {
        "SecretList": [
            {"Name": "secret-1", "SecretVersionsToStages": {"v1": ["AWSCURRENT"]}},
            {"Name": "secret-2", "SecretVersionsToStages": {"v2": ["AWSCURRENT"]}},
        ]
    }

    def _mock_get_secret_value(SecretId: str, **kwargs: object) -> dict[str, object]:
        if SecretId == "secret-1":
            return {"SecretString": json.dumps({"api_token": "abc", "host": "1.2.3.4"}), "VersionId": "v1"}
        return {"SecretString": json.dumps({"db_pass": "xyz"}), "VersionId": "v2"}

    mock_boto.get_secret_value.side_effect = _mock_get_secret_value

    provider = AWSSecretsManagerProvider(client=mock_boto)
    matches = provider.search_secrets_by_value("xyz")

    assert matches == ["secret-2"]


def test_aws_list_secret_versions_sorted_recent_to_old() -> None:
    mock_boto = MagicMock()
    mock_boto.list_secret_version_ids.return_value = {
        "Versions": [
            {
                "VersionId": "v-old",
                "CreatedDate": datetime(2025, 1, 1, tzinfo=UTC),
                "VersionStages": ["AWSPREVIOUS"],
            },
            {
                "VersionId": "v-newest",
                "CreatedDate": datetime(2026, 12, 1, tzinfo=UTC),
                "VersionStages": ["AWSCURRENT"],
            },
        ]
    }

    provider = AWSSecretsManagerProvider(client=mock_boto)
    versions = provider.list_secret_versions("my-secret")

    assert len(versions) == 2
    assert versions[0].version_id == "v-newest"
    assert versions[0].is_current is True
    assert versions[1].version_id == "v-old"
    assert versions[1].is_current is False


def test_aws_list_secrets_paginates_beyond_100() -> None:
    mock_boto = MagicMock()
    page1 = {
        "SecretList": [
            {"Name": f"secret-{i}", "SecretVersionsToStages": {"v1": ["AWSCURRENT"]}} for i in range(100)
        ],
        "NextToken": "token-page-2",
    }
    page2 = {
        "SecretList": [
            {"Name": f"secret-{i}", "SecretVersionsToStages": {"v1": ["AWSCURRENT"]}} for i in range(100, 135)
        ],
    }
    mock_boto.list_secrets.side_effect = [page1, page2]

    provider = AWSSecretsManagerProvider(client=mock_boto)
    secrets = provider.list_secrets()

    assert len(secrets) == 135
    assert secrets[0].secret_id == "secret-0"
    assert secrets[-1].secret_id == "secret-134"
    assert mock_boto.list_secrets.call_count == 2
    assert mock_boto.list_secrets.call_args_list[0].kwargs == {"MaxResults": 100}
    assert mock_boto.list_secrets.call_args_list[1].kwargs == {"MaxResults": 100, "NextToken": "token-page-2"}


def test_aws_list_secrets_respects_max_results_across_pages() -> None:
    mock_boto = MagicMock()
    page1 = {
        "SecretList": [
            {"Name": f"secret-{i}", "SecretVersionsToStages": {"v1": ["AWSCURRENT"]}} for i in range(100)
        ],
        "NextToken": "token-page-2",
    }
    page2 = {
        "SecretList": [
            {"Name": f"secret-{i}", "SecretVersionsToStages": {"v1": ["AWSCURRENT"]}} for i in range(100, 120)
        ],
        "NextToken": "token-page-3",
    }
    mock_boto.list_secrets.side_effect = [page1, page2]

    provider = AWSSecretsManagerProvider(client=mock_boto)
    secrets = provider.list_secrets(max_results=120)

    assert len(secrets) == 120
    assert mock_boto.list_secrets.call_count == 2
    assert mock_boto.list_secrets.call_args_list[1].kwargs == {"MaxResults": 20, "NextToken": "token-page-2"}


def test_aws_refresh_secret_version_copies_raw_content_unchanged() -> None:
    mock_boto = MagicMock()
    mock_boto.get_secret_value.return_value = {"SecretString": "[]"}
    mock_boto.put_secret_value.return_value = {"VersionId": "v-new", "VersionStages": ["AWSCURRENT"]}

    meta = AWSSecretsManagerProvider(client=mock_boto).refresh_secret_version("cust/Cert")

    mock_boto.put_secret_value.assert_called_once_with(SecretId="cust/Cert", SecretString="[]")
    assert meta.version_id == "v-new"
