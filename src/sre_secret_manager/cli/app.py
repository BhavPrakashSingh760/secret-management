"""Typer CLI application entry point."""

from __future__ import annotations

from pathlib import Path

import typer

from sre_secret_manager.cli.commands import (
    bulk_add_key_cli,
    bulk_refresh_cli,
    list_secrets_cli,
    preview_secret_cli,
    rollback_secret_cli,
    status_secret_cli,
    update_secret_cli,
)
from sre_secret_manager.observability.logging import setup_logging

app = typer.Typer(
    name="sre-secret",
    help="SRE Secret Manager: Safe, auditable JSON secret updates across AWS, Azure, ESO, and Kubernetes.",
    no_args_is_help=True,
)


@app.callback()
def main_callback(
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose logging"),
) -> None:
    import logging

    level = logging.DEBUG if verbose else logging.INFO
    setup_logging(level=level)


@app.command("update")
def update_cmd(
    provider: str = typer.Option(..., "--provider", "-p", help="Cloud provider ('aws' or 'azure')"),
    secret: str = typer.Option(..., "--secret", "-s", help="Cloud secret identifier / name"),
    vault_url: str | None = typer.Option(None, "--vault-url", help="Azure Key Vault URL (required for Azure)"),
    region: str | None = typer.Option(None, "--region", help="AWS Region (default: us-east-1)"),
    env: str = typer.Option("nonprod", "--env", "-e", help="Target environment ('nonprod' or 'prod')"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview merge without writing to cloud or triggering ESO"),
    skip_restart: bool = typer.Option(False, "--skip-restart", help="Skip Reloader workload restart verification"),
    from_stdin: bool = typer.Option(False, "--stdin", help="Read JSON update document securely from stdin"),
    mapping: Path | None = typer.Option(None, "--mapping", "-m", help="Path to secret mappings YAML file"),
    k8s_context: str | None = typer.Option(None, "--k8s-context", help="Target Kubernetes context name"),
    eso_namespace: str | None = typer.Option(
        None, "--eso-namespace", help="Target ExternalSecret namespace in Kubernetes"
    ),
    eso_name: str | None = typer.Option(None, "--eso-name", help="Target ExternalSecret resource name"),
    target_k8s_secret: str | None = typer.Option(
        None, "--target-k8s-secret", help="Target Kubernetes Secret name created by ESO"
    ),
    workload_namespace: str | None = typer.Option(
        None, "--workload-namespace", help="Target workload namespace for restart verification"
    ),
    workload_name: str | None = typer.Option(None, "--workload-name", help="Target workload name (e.g. billing-api)"),
    workload_type: str = typer.Option(
        "deployment", "--workload-type", help="Target workload type ('deployment', 'statefulset', 'daemonset')"
    ),
    output_json: bool = typer.Option(False, "--json", help="Output metadata result as JSON"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Automatic confirmation for production updates"),
) -> None:
    """Create or update keys in a cloud secret and optionally trigger ESO synchronization."""
    update_secret_cli(
        provider_name=provider,
        secret_id=secret,
        vault_url=vault_url,
        region=region,
        environment=env,
        dry_run=dry_run,
        skip_restart=skip_restart,
        from_stdin=from_stdin,
        mapping_config=mapping,
        k8s_context=k8s_context,
        eso_namespace=eso_namespace,
        eso_name=eso_name,
        target_k8s_secret=target_k8s_secret,
        workload_namespace=workload_namespace,
        workload_name=workload_name,
        workload_type=workload_type,
        output_json=output_json,
        yes=yes,
    )


@app.command("preview")
def preview_cmd(
    provider: str = typer.Option(..., "--provider", "-p", help="Cloud provider ('aws' or 'azure')"),
    secret: str = typer.Option(..., "--secret", "-s", help="Cloud secret identifier / name"),
    vault_url: str | None = typer.Option(None, "--vault-url", help="Azure Key Vault URL (required for Azure)"),
    region: str | None = typer.Option(None, "--region", help="AWS Region (default: us-east-1)"),
    env: str = typer.Option("nonprod", "--env", "-e", help="Target environment ('nonprod' or 'prod')"),
    from_stdin: bool = typer.Option(False, "--stdin", help="Read JSON update document securely from stdin"),
    output_json: bool = typer.Option(False, "--json", help="Output metadata result as JSON"),
) -> None:
    """Preview keys that would be updated/preserved without modifying cloud secret or Kubernetes."""
    preview_secret_cli(
        provider_name=provider,
        secret_id=secret,
        vault_url=vault_url,
        region=region,
        environment=env,
        from_stdin=from_stdin,
        output_json=output_json,
    )


@app.command("list")
def list_cmd(
    provider: str = typer.Option(..., "--provider", "-p", help="Cloud provider ('aws' or 'azure')"),
    vault_url: str | None = typer.Option(None, "--vault-url", help="Azure Key Vault URL (required for Azure)"),
    region: str | None = typer.Option(None, "--region", help="AWS Region (default: us-east-1)"),
    prefix: str | None = typer.Option(None, "--prefix", help="Filter secrets by prefix or name"),
    contains_key: str | None = typer.Option(
        None,
        "--contains-key",
        "-k",
        help="Find all secrets containing this JSON key name (comma-separate multiple keys to match any)",
    ),
    contains_value: str | None = typer.Option(
        None, "--contains-value", help="Find all secrets containing this specific JSON value"
    ),
    max_results: int = typer.Option(50, "--max-results", "-n", help="Maximum number of secrets to list"),
    output_json: bool = typer.Option(False, "--json", help="Output list as JSON"),
) -> None:
    """List secrets available in the cloud provider, optionally filtering by key name or value."""
    list_secrets_cli(
        provider_name=provider,
        vault_url=vault_url,
        region=region,
        prefix=prefix,
        contains_key=contains_key,
        contains_value=contains_value,
        max_results=max_results,
        output_json=output_json,
    )


@app.command("status")
def status_cmd(
    provider: str = typer.Option(..., "--provider", "-p", help="Cloud provider ('aws' or 'azure')"),
    secret: str = typer.Option(..., "--secret", "-s", help="Cloud secret identifier / name"),
    vault_url: str | None = typer.Option(None, "--vault-url", help="Azure Key Vault URL (required for Azure)"),
    region: str | None = typer.Option(None, "--region", help="AWS Region (default: us-east-1)"),
    output_json: bool = typer.Option(False, "--json", help="Output metadata result as JSON"),
) -> None:
    """Display metadata and current version ID for a cloud secret."""
    status_secret_cli(
        provider_name=provider,
        secret_id=secret,
        vault_url=vault_url,
        region=region,
        output_json=output_json,
    )


@app.command("ui")
def ui_cmd(
    host: str = typer.Option("127.0.0.1", "--host", "-h", help="Bind host for local web UI"),
    port: int = typer.Option(8000, "--port", "-p", help="Bind port for local web UI"),
    open_browser: bool = typer.Option(False, "--open-browser", "-b", help="Automatically open the default web browser"),
) -> None:
    """Launch the local SRE Secret Management Portal with forms (uses your active CLI login)."""
    from sre_secret_manager.ui.server import start_ui_server

    typer.echo(f"Starting SRE Secret Manager Web Portal on http://{host}:{port} ...")
    start_ui_server(host=host, port=port, open_browser=open_browser)


@app.command("bulk-add-key")
def bulk_add_key_cmd(
    provider: str = typer.Option(..., "--provider", "-p", help="Cloud provider ('aws' or 'azure')"),
    key: str = typer.Option(..., "--key", "-k", help="Key name to add to every secret (value is prompted, hidden)"),
    vault_url: str | None = typer.Option(None, "--vault-url", help="Azure Key Vault URL (required for Azure)"),
    region: str | None = typer.Option(None, "--region", help="AWS Region (default: us-east-1)"),
    prefix: str | None = typer.Option(None, "--prefix", help="Only target secrets matching this prefix or name"),
    env: str = typer.Option("nonprod", "--env", "-e", help="Target environment ('nonprod' or 'prod')"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Report which secrets would change without writing"),
    output_json: bool = typer.Option(False, "--json", help="Output result as JSON"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    delay: float = typer.Option(10.0, "--delay", min=0, help="Seconds to wait between secret writes"),
    max_secrets: int | None = typer.Option(None, "--max-secrets", min=1, help="Write at most N secrets per run"),
) -> None:
    """Add one key/value to ALL secrets in the selected AWS region or Azure Key Vault (existing keys are skipped)."""
    bulk_add_key_cli(
        provider_name=provider,
        key=key,
        vault_url=vault_url,
        region=region,
        prefix=prefix,
        environment=env,
        dry_run=dry_run,
        output_json=output_json,
        yes=yes,
        delay_seconds=delay,
        max_secrets=max_secrets,
    )


@app.command("bulk-refresh")
def bulk_refresh_cmd(
    provider: str = typer.Option(..., "--provider", "-p", help="Cloud provider ('aws' or 'azure')"),
    vault_url: str | None = typer.Option(None, "--vault-url", help="Azure Key Vault URL (required for Azure)"),
    region: str | None = typer.Option(None, "--region", help="AWS Region (default: us-east-1)"),
    prefix: str | None = typer.Option(None, "--prefix", help="Only target secrets matching this prefix or name"),
    env: str = typer.Option("nonprod", "--env", "-e", help="Target environment ('nonprod' or 'prod')"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Report which secrets would be refreshed without writing"),
    output_json: bool = typer.Option(False, "--json", help="Output result as JSON"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    delay: float = typer.Option(10.0, "--delay", min=0, help="Seconds to wait between secret writes"),
    max_secrets: int | None = typer.Option(None, "--max-secrets", min=1, help="Write at most N secrets per run"),
) -> None:
    """Create a new version (same content) of ALL secrets in the selected AWS region or Azure Key Vault."""
    bulk_refresh_cli(
        provider_name=provider,
        vault_url=vault_url,
        region=region,
        prefix=prefix,
        environment=env,
        dry_run=dry_run,
        output_json=output_json,
        yes=yes,
        delay_seconds=delay,
        max_secrets=max_secrets,
    )


@app.command("rollback")
def rollback_cmd(
    provider: str = typer.Option(..., "--provider", "-p", help="Cloud provider ('aws' or 'azure')"),
    secret: str = typer.Option(..., "--secret", "-s", help="Cloud secret identifier / name"),
    version: str = typer.Option(..., "--version", help="Historical version ID to restore"),
    vault_url: str | None = typer.Option(None, "--vault-url", help="Azure Key Vault URL (required for Azure)"),
    region: str | None = typer.Option(None, "--region", help="AWS Region (default: us-east-1)"),
    env: str = typer.Option("nonprod", "--env", "-e", help="Target environment ('nonprod' or 'prod')"),
    skip_restart: bool = typer.Option(False, "--skip-restart", help="Skip Reloader workload restart verification"),
    mapping: Path | None = typer.Option(None, "--mapping", "-m", help="Path to secret mappings YAML file"),
    output_json: bool = typer.Option(False, "--json", help="Output metadata result as JSON"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Automatic confirmation for production rollback"),
) -> None:
    """Roll back cloud secret to a specified historical version by writing it as a new version."""
    rollback_secret_cli(
        provider_name=provider,
        secret_id=secret,
        version_id=version,
        vault_url=vault_url,
        region=region,
        environment=env,
        skip_restart=skip_restart,
        mapping_config=mapping,
        output_json=output_json,
        yes=yes,
    )


if __name__ == "__main__":
    app()
