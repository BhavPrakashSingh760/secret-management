"""Unit tests for Typer CLI commands."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from typer.testing import CliRunner

from sre_secret_manager.cli.app import app
from sre_secret_manager.core.models import CloudProvider, SecretMetadata
from sre_secret_manager.security.redaction import SafeSecretPayload

runner = CliRunner()


@patch("sre_secret_manager.cli.commands.get_provider")
def test_cli_update_interactive_aws(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.provider_type = CloudProvider.AWS
    mock_prov.get_secret.return_value = (
        SafeSecretPayload({"user": "app", "password": "old_password"}),
        SecretMetadata(secret_id="db/creds", provider=CloudProvider.AWS, version_id="v1"),
    )
    mock_prov.update_secret.return_value = SecretMetadata(
        secret_id="db/creds", provider=CloudProvider.AWS, version_id="v2", key_count=2
    )
    mock_get_provider.return_value = mock_prov

    # Input: key name 'password', hidden value 'new_secret_val', then empty key to finish
    user_input = "password\nnew_secret_val\n\n"
    res = runner.invoke(
        app,
        ["update", "--provider", "aws", "--secret", "db/creds", "--yes"],
        input=user_input,
    )

    assert res.exit_code == 0
    assert "COMPLETED" in res.stdout
    assert "Updated Keys" in res.stdout
    assert "password" in res.stdout
    # Ensure raw secret value is not printed
    assert "new_secret_val" not in res.stdout


@patch("sre_secret_manager.cli.commands.get_provider")
def test_cli_update_stdin_azure_json(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.provider_type = CloudProvider.AZURE
    mock_prov.get_secret.return_value = (
        SafeSecretPayload({"api_key": "old"}),
        SecretMetadata(secret_id="api-keys", provider=CloudProvider.AZURE, version_id="az1"),
    )
    mock_prov.update_secret.return_value = SecretMetadata(
        secret_id="api-keys", provider=CloudProvider.AZURE, version_id="az2", key_count=1
    )
    mock_get_provider.return_value = mock_prov

    stdin_json = json.dumps({"api_key": "super_key_999"})
    res = runner.invoke(
        app,
        [
            "update",
            "--provider",
            "azure",
            "--secret",
            "api-keys",
            "--vault-url",
            "https://test.vault.azure.net",
            "--stdin",
            "--yes",
            "--json",
        ],
        input=stdin_json,
    )

    assert res.exit_code == 0
    parsed_out = json.loads(res.stdout)
    assert parsed_out["state"] == "COMPLETED"
    assert parsed_out["updated_keys"] == ["api_key"]
    assert "super_key_999" not in res.stdout


@patch("sre_secret_manager.cli.commands.get_provider")
def test_cli_preview_command(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.provider_type = CloudProvider.AWS
    mock_prov.get_secret.return_value = (
        SafeSecretPayload({"user": "app", "password": "old"}),
        SecretMetadata(secret_id="db/creds", provider=CloudProvider.AWS, version_id="v1"),
    )
    mock_get_provider.return_value = mock_prov

    stdin_json = json.dumps({"password": "preview_new_pass"})
    res = runner.invoke(
        app,
        ["preview", "--provider", "aws", "--secret", "db/creds", "--stdin"],
        input=stdin_json,
    )

    assert res.exit_code == 0
    assert "Dry Run" in res.stdout
    assert "preview_new_pass" not in res.stdout


@patch("sre_secret_manager.cli.commands.get_provider")
def test_cli_list_command(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.provider_type = CloudProvider.AWS
    mock_prov.list_secrets.return_value = [
        SecretMetadata(
            secret_id="int-preprod-01-aw-uswest2-int-preprod-01-wmio-01-elasticache-secret",
            provider=CloudProvider.AWS,
            version_id="v1",
            exists=True,
        ),
        SecretMetadata(
            secret_id="TLM/Automation/Credentials",
            provider=CloudProvider.AWS,
            version_id="v2",
            exists=True,
        ),
    ]
    mock_get_provider.return_value = mock_prov

    res = runner.invoke(app, ["list", "--provider", "aws", "--region", "us-west-2", "--json"])

    assert res.exit_code == 0
    assert "TLM/Automation/Credentials" in res.stdout
    assert "int-preprod-01-aw-uswest2-int-preprod-01-wmio-01-elasticache-secret" in res.stdout


@patch("sre_secret_manager.cli.commands.get_provider")
def test_cli_list_contains_value_command(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.provider_type = CloudProvider.AWS
    mock_prov.search_secrets_by_value.return_value = ["TLM/Automation/Credentials"]
    mock_prov.get_metadata.return_value = SecretMetadata(
        secret_id="TLM/Automation/Credentials",
        provider=CloudProvider.AWS,
        version_id="v2",
        exists=True,
    )
    mock_get_provider.return_value = mock_prov

    res = runner.invoke(
        app, ["list", "--provider", "aws", "--region", "us-west-2", "--contains-value", "my_val", "--json"]
    )

    assert res.exit_code == 0
    assert "TLM/Automation/Credentials" in res.stdout
    mock_prov.search_secrets_by_value.assert_called_once_with(value="my_val", prefix=None, max_results=50)


@patch("sre_secret_manager.cli.commands.get_provider")
def test_cli_status_command(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.provider_type = CloudProvider.AWS
    mock_prov.get_metadata.return_value = SecretMetadata(
        secret_id="db/creds",
        provider=CloudProvider.AWS,
        version_id="v123",
        exists=True,
        staging_labels=["AWSCURRENT"],
        key_count=4,
    )
    mock_get_provider.return_value = mock_prov

    res = runner.invoke(app, ["status", "--provider", "aws", "--secret", "db/creds"])

    assert res.exit_code == 0
    assert "v123" in res.stdout
    assert "AWSCURRENT" in res.stdout


@patch("sre_secret_manager.cli.commands.get_provider")
def test_cli_rollback_command(mock_get_provider: MagicMock) -> None:
    mock_prov = MagicMock()
    mock_prov.provider_type = CloudProvider.AWS
    mock_prov.get_metadata.return_value = SecretMetadata(
        secret_id="db/creds", provider=CloudProvider.AWS, version_id="vCurrent", exists=True
    )
    mock_prov.rollback_secret_to_version.return_value = SecretMetadata(
        secret_id="db/creds", provider=CloudProvider.AWS, version_id="vNewRolledBack", key_count=2
    )
    mock_get_provider.return_value = mock_prov

    res = runner.invoke(
        app,
        ["rollback", "--provider", "aws", "--secret", "db/creds", "--version", "vHistoricalTarget", "--yes"],
    )

    assert res.exit_code == 0
    assert "vNewRolledBack" in res.stdout
