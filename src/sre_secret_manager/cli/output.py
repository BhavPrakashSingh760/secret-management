"""Rich-formatted console and JSON output (metadata only)."""

from __future__ import annotations

import json

from rich.console import Console
from rich.table import Table

from sre_secret_manager.core.models import BulkAddResult, OperationResult, SecretMetadata

console = Console(stderr=False)


def render_operation_result(result: OperationResult, output_json: bool = False) -> None:
    """Print operation result metadata to console or stdout as JSON."""
    if output_json:
        print(result.model_dump_json(indent=2))
        return

    status_color = "green" if result.state.value in ("COMPLETED", "SYNCED") else "yellow"
    if "FAILED" in result.state.value:
        status_color = "red"

    table = Table(title=f"Operation [{result.operation_id}] Summary", show_header=True)
    table.add_column("Property", style="cyan")
    table.add_column("Value", style="white")

    table.add_row("Provider", result.provider.value.upper())
    table.add_row("Secret Identifier", result.secret_id)
    table.add_row("Environment", result.environment)
    table.add_row("Final State", f"[{status_color}]{result.state.value}[/{status_color}]")
    table.add_row("Previous Version", result.previous_version_id or "N/A")
    table.add_row("New Version", result.new_version_id or "N/A")
    table.add_row("Updated Keys", ", ".join(result.updated_keys) if result.updated_keys else "None")
    table.add_row("Total Document Keys", str(result.total_keys))
    table.add_row("Is No-Op", str(result.is_noop))
    table.add_row("Dry Run", str(result.dry_run))
    table.add_row("Elapsed Time", f"{result.elapsed_seconds}s")
    table.add_row("Message", result.message)

    console.print(table)

    if result.target_results:
        t_table = Table(title="Kubernetes Target Synchronization Status", show_header=True)
        t_table.add_column("Cluster", style="magenta")
        t_table.add_column("Namespace", style="cyan")
        t_table.add_column("ExternalSecret", style="blue")
        t_table.add_column("Target Secret", style="yellow")
        t_table.add_column("Synced", style="white")
        t_table.add_column("Workloads", style="white")
        t_table.add_column("Status", style="white")

        for tr in result.target_results:
            synced_str = "[green]Yes[/green]" if tr.synced else "[red]No[/red]"
            wl_summary = (
                ", ".join(f"{w.kind}/{w.name} ({'ready' if w.healthy else 'unready'})" for w in tr.workloads_restarted)
                if tr.workloads_restarted
                else "None / Skipped"
            )
            t_table.add_row(
                tr.cluster,
                tr.namespace,
                tr.external_secret_name,
                tr.target_k8s_secret_name,
                synced_str,
                wl_summary,
                tr.state.value,
            )

        console.print(t_table)


def render_secret_metadata(metadata: SecretMetadata, output_json: bool = False) -> None:
    """Print cloud secret metadata."""
    if output_json:
        print(metadata.model_dump_json(indent=2))
        return

    table = Table(title=f"Secret Metadata: {metadata.secret_id}", show_header=True)
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="white")

    table.add_row("Exists", "[green]Yes[/green]" if metadata.exists else "[red]No[/red]")
    table.add_row("Provider", metadata.provider.value.upper())
    table.add_row("Current Version ID", metadata.version_id or "N/A")
    table.add_row("Created/Updated Date", str(metadata.created_date) if metadata.created_date else "N/A")
    table.add_row("Staging Labels", ", ".join(metadata.staging_labels) if metadata.staging_labels else "None")
    table.add_row("Total Key Count", str(metadata.key_count))

    console.print(table)


def render_bulk_add_result(result: BulkAddResult, output_json: bool = False) -> None:
    """Print bulk add-key result (names and statuses only, never values)."""
    if output_json:
        print(result.model_dump_json(indent=2))
        return

    is_refresh = result.key == "*REFRESH*"
    title = "Bulk Refresh Versions" if is_refresh else f"Bulk Add Key '{result.key}'"
    table = Table(title=f"{title} ({result.provider.value.upper()})", show_header=True)
    table.add_column("Secret", style="cyan", overflow="fold")
    table.add_column("Status", style="white")
    table.add_column("Message", style="dim")
    for i in result.items:
        color = {"failed": "red", "skipped_exists": "yellow", "skipped_unsupported": "yellow"}.get(i.status, "green")
        table.add_row(i.secret_id, f"[{color}]{i.status}[/{color}]", i.message)

    console.print(table)
    label = ("would refresh" if result.dry_run else "refreshed") if is_refresh else (
        "would add" if result.dry_run else "added"
    )
    console.print(
        f"[dim]Total: {result.total} | {label}: {result.added} | "
        f"skipped: {result.skipped} | deferred: {result.deferred} | failed: {result.failed} | "
        f"batch: {result.batch_id}[/dim]"
    )


def render_secrets_list(secrets: list[SecretMetadata], output_json: bool = False) -> None:
    """Print list of secrets discovered in the provider."""
    if output_json:
        print(json.dumps([s.model_dump(mode="json") for s in secrets], indent=2))
        return

    table = Table(title="Cloud Secrets Discovery", show_header=True)
    table.add_column("Secret Name / Path", style="cyan", no_wrap=False, overflow="fold")
    table.add_column("Provider", style="magenta")
    table.add_column("Latest Version", style="yellow")
    table.add_column("Last Changed / Created", style="white")

    for s in secrets:
        table.add_row(
            s.secret_id,
            s.provider.value.upper(),
            s.version_id or "N/A",
            str(s.created_date) if s.created_date else "N/A",
        )

    console.print(table)
    console.print(f"[dim]Total secrets found: {len(secrets)}[/dim]")
