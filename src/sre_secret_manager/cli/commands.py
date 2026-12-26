"""CLI command implementations."""

from __future__ import annotations

import concurrent.futures
import logging
from pathlib import Path

import typer
import yaml

from sre_secret_manager.cli.output import (
    render_bulk_add_result,
    render_operation_result,
    render_secret_metadata,
    render_secrets_list,
)
from sre_secret_manager.cli.prompts import (
    collect_secret_updates_interactively,
    read_updates_from_stdin,
)
from sre_secret_manager.core.exceptions import SRESecretError
from sre_secret_manager.core.models import (
    ClusterTargetMapping,
    OperationState,
    SecretMappingConfig,
    WorkloadTarget,
)
from sre_secret_manager.core.workflow import SecretWorkflowEngine
from sre_secret_manager.providers.factory import get_provider

logger = logging.getLogger("sre_secret_manager.cli")


def _load_mappings_from_file(config_file: Path | None, secret_id: str) -> list[ClusterTargetMapping]:
    """Optionally load explicit target mappings from a yaml configuration file."""
    if not config_file or not config_file.exists():
        return []

    try:
        with open(config_file, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}

        mappings_list = data.get("mappings", [])
        for m in mappings_list:
            if m.get("secret_id") == secret_id:
                cfg = SecretMappingConfig.model_validate(m)
                return cfg.targets
    except Exception as e:
        logger.warning("Could not parse target mappings file '%s': %s", config_file, e)

    return []


def update_secret_cli(
    provider_name: str,
    secret_id: str,
    vault_url: str | None = None,
    region: str | None = None,
    environment: str = "nonprod",
    dry_run: bool = False,
    skip_restart: bool = False,
    from_stdin: bool = False,
    mapping_config: Path | None = None,
    k8s_context: str | None = None,
    eso_namespace: str | None = None,
    eso_name: str | None = None,
    target_k8s_secret: str | None = None,
    workload_namespace: str | None = None,
    workload_name: str | None = None,
    workload_type: str = "deployment",
    output_json: bool = False,
    yes: bool = False,
) -> None:
    """Update keys in a cloud secret securely."""
    # Always require confirmation unless --yes is provided or dry-run
    if not dry_run and not yes:
        confirmed = typer.confirm(
            f"Are you sure you want to update secret '{secret_id}' on {provider_name}?",
            default=False,
        )
        if not confirmed:
            typer.echo("Aborted by user.")
            raise typer.Exit(code=1)

    try:
        provider = get_provider(
            provider_type=provider_name,
            vault_url=vault_url,
            region_name=region,
        )

        existing_keys: list[str] = []
        if not from_stdin:
            try:
                payload, _ = provider.get_secret(secret_id)
                existing_keys = payload.keys()
            except Exception:
                existing_keys = []

        # Collect updates securely
        if from_stdin:
            updates = read_updates_from_stdin()
        else:
            updates = collect_secret_updates_interactively(existing_keys=existing_keys)

        targets = _load_mappings_from_file(mapping_config, secret_id)
        if not targets and eso_name and eso_namespace:
            wl = [WorkloadTarget(kind=workload_type.capitalize(), name=workload_name)] if workload_name else []
            targets = [
                ClusterTargetMapping(
                    cluster=k8s_context or "default",
                    namespace=eso_namespace,
                    external_secret_name=eso_name,
                    target_k8s_secret_name=target_k8s_secret or eso_name,
                    restart_enabled=bool(workload_name),
                    workloads=wl,
                )
            ]

        engine = SecretWorkflowEngine()
        result = engine.execute_update(
            provider=provider,
            secret_id=secret_id,
            updates=updates,
            environment=environment,
            dry_run=dry_run,
            skip_restart=skip_restart,
            targets=targets if targets else None,
        )

        render_operation_result(result, output_json=output_json)

        if result.state in (OperationState.FAILED, OperationState.ROLLOUT_FAILED):
            raise typer.Exit(code=1)

    except SRESecretError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=1) from e


def preview_secret_cli(
    provider_name: str,
    secret_id: str,
    vault_url: str | None = None,
    region: str | None = None,
    environment: str = "nonprod",
    from_stdin: bool = False,
    output_json: bool = False,
) -> None:
    """Preview changes to a cloud secret without writing."""
    if from_stdin:
        updates = read_updates_from_stdin()
    else:
        updates = collect_secret_updates_interactively()

    try:
        provider = get_provider(
            provider_type=provider_name,
            vault_url=vault_url,
            region_name=region,
        )
        engine = SecretWorkflowEngine()
        result = engine.execute_preview(
            provider=provider,
            secret_id=secret_id,
            updates=updates,
            environment=environment,
        )

        render_operation_result(result, output_json=output_json)

    except SRESecretError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=1) from e


def status_secret_cli(
    provider_name: str,
    secret_id: str,
    vault_url: str | None = None,
    region: str | None = None,
    output_json: bool = False,
) -> None:
    """Inspect metadata for a cloud secret."""
    try:
        provider = get_provider(
            provider_type=provider_name,
            vault_url=vault_url,
            region_name=region,
        )
        engine = SecretWorkflowEngine()
        metadata = engine.execute_status(provider=provider, secret_id=secret_id)
        render_secret_metadata(metadata, output_json=output_json)
    except SRESecretError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=1) from e


def list_secrets_cli(
    provider_name: str,
    vault_url: str | None = None,
    region: str | None = None,
    prefix: str | None = None,
    contains_key: str | None = None,
    contains_value: str | None = None,
    max_results: int | None = None,
    output_json: bool = False,
) -> None:
    """List secrets in cloud provider, optionally filtering by key name or value."""
    try:
        provider = get_provider(
            provider_type=provider_name,
            vault_url=vault_url,
            region_name=region,
        )
        if contains_key and contains_value:
            key_matches = set(
                provider.search_secrets_by_key(key_name=contains_key, prefix=prefix, max_results=max_results)
            )
            val_matches = set(
                provider.search_secrets_by_value(value=contains_value, prefix=prefix, max_results=max_results)
            )
            matching_ids = list(key_matches & val_matches)
            if matching_ids:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, len(matching_ids))) as executor:
                    secrets = list(executor.map(provider.get_metadata, matching_ids))
            else:
                secrets = []
        elif contains_key:
            matching_ids = provider.search_secrets_by_key(key_name=contains_key, prefix=prefix, max_results=max_results)
            if matching_ids:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, len(matching_ids))) as executor:
                    secrets = list(executor.map(provider.get_metadata, matching_ids))
            else:
                secrets = []
        elif contains_value:
            matching_ids = provider.search_secrets_by_value(
                value=contains_value, prefix=prefix, max_results=max_results
            )
            if matching_ids:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, len(matching_ids))) as executor:
                    secrets = list(executor.map(provider.get_metadata, matching_ids))
            else:
                secrets = []
        else:
            secrets = provider.list_secrets(prefix=prefix, max_results=max_results)
        render_secrets_list(secrets, output_json=output_json)
    except SRESecretError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=1) from e


def bulk_add_key_cli(
    provider_name: str,
    key: str,
    vault_url: str | None = None,
    region: str | None = None,
    prefix: str | None = None,
    environment: str = "nonprod",
    dry_run: bool = False,
    output_json: bool = False,
    yes: bool = False,
    delay_seconds: float = 10.0,
    max_secrets: int | None = None,
) -> None:
    """Add one key/value (value prompted, hidden) to all secrets in the selected AWS region / Azure Key Vault."""
    value = typer.prompt(f"Value for '{key}' (hidden)", hide_input=True)

    if not dry_run and not yes:
        scope = vault_url if provider_name.lower() == "azure" else (region or "default region")
        confirmed = typer.confirm(
            f"Add key '{key}' to ALL secrets in {provider_name} ({scope})?",
            default=False,
        )
        if not confirmed:
            typer.echo("Aborted by user.")
            raise typer.Exit(code=1)

    try:
        provider = get_provider(provider_type=provider_name, vault_url=vault_url, region_name=region)
        result = SecretWorkflowEngine().execute_bulk_add_key(
            provider=provider,
            key=key,
            value=value,
            prefix=prefix,
            environment=environment,
            dry_run=dry_run,
            delay_seconds=delay_seconds,
            max_secrets=max_secrets,
        )
        render_bulk_add_result(result, output_json=output_json)
        if result.failed:
            raise typer.Exit(code=1)
    except SRESecretError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=1) from e


def bulk_refresh_cli(
    provider_name: str,
    vault_url: str | None = None,
    region: str | None = None,
    prefix: str | None = None,
    environment: str = "nonprod",
    dry_run: bool = False,
    output_json: bool = False,
    yes: bool = False,
    delay_seconds: float = 10.0,
    max_secrets: int | None = None,
) -> None:
    """Write a new version (same content) of all secrets in the selected AWS region / Azure Key Vault."""
    if not dry_run and not yes:
        scope = vault_url if provider_name.lower() == "azure" else (region or "default region")
        confirmed = typer.confirm(
            f"Create a new version (same content) of ALL secrets in {provider_name} ({scope})?",
            default=False,
        )
        if not confirmed:
            typer.echo("Aborted by user.")
            raise typer.Exit(code=1)

    try:
        provider = get_provider(provider_type=provider_name, vault_url=vault_url, region_name=region)
        result = SecretWorkflowEngine().execute_bulk_refresh(
            provider=provider,
            prefix=prefix,
            environment=environment,
            dry_run=dry_run,
            delay_seconds=delay_seconds,
            max_secrets=max_secrets,
        )
        render_bulk_add_result(result, output_json=output_json)
        if result.failed:
            raise typer.Exit(code=1)
    except SRESecretError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=1) from e


def rollback_secret_cli(
    provider_name: str,
    secret_id: str,
    version_id: str,
    vault_url: str | None = None,
    region: str | None = None,
    environment: str = "nonprod",
    skip_restart: bool = False,
    mapping_config: Path | None = None,
    output_json: bool = False,
    yes: bool = False,
) -> None:
    """Roll back cloud secret to a specified historical version."""
    if not yes:
        confirmed = typer.confirm(
            f"Are you sure you want to roll back secret '{secret_id}' to version '{version_id}' on {provider_name}?",
            default=False,
        )
        if not confirmed:
            typer.echo("Aborted by user.")
            raise typer.Exit(code=1)

    targets = _load_mappings_from_file(mapping_config, secret_id)

    try:
        provider = get_provider(
            provider_type=provider_name,
            vault_url=vault_url,
            region_name=region,
        )
        engine = SecretWorkflowEngine()
        result = engine.execute_rollback(
            provider=provider,
            secret_id=secret_id,
            target_version_id=version_id,
            environment=environment,
            skip_restart=skip_restart,
            targets=targets if targets else None,
        )

        render_operation_result(result, output_json=output_json)

        if result.state in (OperationState.FAILED, OperationState.ROLLOUT_FAILED):
            raise typer.Exit(code=1)

    except SRESecretError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=1) from e
