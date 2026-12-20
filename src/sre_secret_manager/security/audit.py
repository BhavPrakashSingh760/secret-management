"""Structured, metadata-only audit logging."""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sre_secret_manager.core.models import CloudProvider, OperationState

logger = logging.getLogger("sre_secret_manager.audit")


class AuditEvent(BaseModel):
    """Immutable audit record containing metadata only, never secret payloads."""

    operation_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    actor: str = "operator"
    provider: CloudProvider
    secret_id: str
    environment: str
    state: OperationState
    action: str  # update, preview, rollback, status
    requested_key_count: int
    updated_key_names: list[str] = Field(default_factory=list)
    previous_version_id: str | None = None
    new_version_id: str | None = None
    target_clusters: list[str] = Field(default_factory=list)
    approver: str | None = None
    approval_reference: str | None = None
    is_noop: bool = False
    dry_run: bool = False
    details: dict[str, Any] = Field(default_factory=dict)
    error_message: str | None = None

    def to_json(self) -> str:
        return self.model_dump_json(indent=2)


class AuditLogger:
    """Manages recording of audit events to file and structured logger."""

    def __init__(self, log_path: Path | None = None) -> None:
        self.log_path = log_path

    def record_event(self, event: AuditEvent) -> None:
        """Record an audit event."""
        event_dict = event.model_dump(mode="json")
        logger.info("AUDIT_EVENT: %s", json.dumps(event_dict))

        if self.log_path:
            try:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(event_dict) + "\n")
            except Exception as e:
                # Do not crash the application on audit write error, but write to stderr
                sys.stderr.write(f"Failed to write audit event to file: {e}\n")
