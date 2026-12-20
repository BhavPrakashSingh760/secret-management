"""Secure input prompts with hidden interactive inputs and stdin support."""

from __future__ import annotations

import json
import sys
from typing import Any

import typer

from sre_secret_manager.core.exceptions import MalformedSecretJSONError, SRESecretError


def collect_secret_updates_interactively(existing_keys: list[str] | None = None) -> dict[str, str]:
    """Collect key-value updates interactively with hidden value entry.

    Values are entered with `hide_input=True` so they never echo to terminal or shell history.
    If `existing_keys` are provided, displays them so the operator knows what keys exist in the secret.
    """
    updates: dict[str, str] = {}

    if existing_keys:
        typer.echo(f"\n[i] Existing keys in secret: {', '.join(sorted(existing_keys))}")
        typer.echo("Select an existing key or enter a new key name to update.")
    else:
        typer.echo("\nEnter keys to update (press Enter on empty key when done):")

    while True:
        key = typer.prompt("Key name to update (or Enter to finish)", default="", show_default=False).strip()
        if not key:
            if not updates:
                typer.echo("No keys entered. Aborting.")
                raise typer.Exit(code=1)
            break

        # Hidden input for value
        val = typer.prompt(f"Secret value for '{key}' (hidden)", hide_input=True)
        updates[key] = val
        typer.echo(f"  [+] Staged key '{key}' for update (value hidden)")

    return updates


def read_updates_from_stdin() -> dict[str, Any]:
    """Read JSON updates securely from stdin stream for automation."""
    if sys.stdin.isatty():
        raise SRESecretError("Stdin flag was set but stdin is an interactive TTY with no piped data.")

    content = sys.stdin.read().strip()
    if not content:
        raise MalformedSecretJSONError("Received empty input from stdin")

    try:
        parsed = json.loads(content)
        if not isinstance(parsed, dict):
            raise MalformedSecretJSONError("Stdin JSON must be a key-value object")
        return parsed
    except json.JSONDecodeError as e:
        raise MalformedSecretJSONError(f"Invalid JSON from stdin: {e}") from e
