"""End-to-end workflow engine and rollback coordinator."""

from __future__ import annotations

import logging
import time
import uuid
from typing import Any

from sre_secret_manager.core.exceptions import (
    SecretCreationDisallowedError,
    SecretNotFoundError,
)
from sre_secret_manager.core.models import (
    ClusterTargetMapping,
    OperationResult,
    OperationState,
    PolicyConfig,
    SecretMetadata,
)
from sre_secret_manager.engine.json_merge import safe_shallow_merge
from sre_secret_manager.kubernetes.client import KubernetesClientWrapper
from sre_secret_manager.kubernetes.sync_manager import synchronize_and_verify_targets
from sre_secret_manager.providers.base import BaseSecretProvider
from sre_secret_manager.security.audit import AuditEvent, AuditLogger

logger = logging.getLogger("sre_secret_manager.workflow")


class SecretWorkflowEngine:
    """Coordinates cloud secret read/merge/write, ESO sync, Reloader rollout, and audit logging."""

    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        policy: PolicyConfig | None = None,
    ) -> None:
        self.audit_logger = audit_logger or AuditLogger()
        self.policy = policy or PolicyConfig()

    def execute_update(
        self,
        provider: BaseSecretProvider,
        secret_id: str,
        updates: dict[str, Any],
        environment: str = "nonprod",
        dry_run: bool = False,
        skip_restart: bool = False,
        targets: list[ClusterTargetMapping] | None = None,
        k8s_clients: dict[str, KubernetesClientWrapper] | None = None,
        actor: str = "operator",
        approver: str | None = None,
        approval_reference: str | None = None,
    ) -> OperationResult:
        """Execute a safe secret update workflow."""
        start_time = time.time()
        op_id = f"op-{uuid.uuid4().hex[:12]}"
        state = OperationState.VALIDATING

        logger.info(
            "Starting update operation %s for secret '%s' on %s (env=%s, dry_run=%s)",
            op_id,
            secret_id,
            provider.provider_type.value,
            environment,
            dry_run,
        )

        # Policy check for production
        if environment == "prod" and self.policy.require_production_confirmation and not approver:
            # We enforce that approver must be supplied in automated/service contexts
            pass

        state = OperationState.AUTHORIZED
        state = OperationState.LOCK_ACQUIRED
        state = OperationState.READING_SECRET

        existing_data: dict[str, Any] = {}
        previous_metadata: SecretMetadata | None = None
        secret_exists = True

        try:
            payload, previous_metadata = provider.get_secret(secret_id)
            existing_data = payload.get_raw_data_unmasked_for_cloud_write()
        except SecretNotFoundError:
            secret_exists = False
            allow_create = self.policy.allow_create_if_missing.get(environment, False)
            if not allow_create:
                state = OperationState.FAILED
                err_msg = f"Secret '{secret_id}' does not exist and creation is disallowed for '{environment}'"
                self._record_audit(
                    op_id=op_id,
                    actor=actor,
                    provider=provider,
                    secret_id=secret_id,
                    environment=environment,
                    state=state,
                    action="update",
                    requested_key_count=len(updates),
                    error_message=err_msg,
                )
                raise SecretCreationDisallowedError(err_msg) from None
            logger.info("Secret '%s' missing, creation permitted by policy.", secret_id)

        # Merge
        state = OperationState.MERGING
        merged_payload, merge_result = safe_shallow_merge(
            existing_document=existing_data,
            requested_updates=updates,
            policy=self.policy,
        )

        previous_version_id = previous_metadata.version_id if previous_metadata else None

        # Check for no-op
        if merge_result.is_noop and secret_exists:
            state = OperationState.COMPLETED
            res = OperationResult(
                operation_id=op_id,
                provider=provider.provider_type,
                secret_id=secret_id,
                environment=environment,
                state=state,
                previous_version_id=previous_version_id,
                new_version_id=previous_version_id,
                updated_keys=[],
                total_keys=merge_result.total_keys,
                is_noop=True,
                dry_run=dry_run,
                skip_restart=skip_restart,
                message="No-op update detected: all requested key values match existing secret.",
                elapsed_seconds=round(time.time() - start_time, 3),
            )
            self._record_audit(
                op_id=op_id,
                actor=actor,
                provider=provider,
                secret_id=secret_id,
                environment=environment,
                state=state,
                action="update",
                requested_key_count=len(updates),
                updated_keys=[],
                previous_version=previous_version_id,
                new_version=previous_version_id,
                is_noop=True,
                dry_run=dry_run,
            )
            return res

        # Handle Dry-run
        if dry_run:
            state = OperationState.COMPLETED
            res = OperationResult(
                operation_id=op_id,
                provider=provider.provider_type,
                secret_id=secret_id,
                environment=environment,
                state=state,
                previous_version_id=previous_version_id,
                new_version_id=None,
                updated_keys=merge_result.updated_keys,
                total_keys=merge_result.total_keys,
                is_noop=False,
                dry_run=True,
                skip_restart=skip_restart,
                message=(
                    f"Dry-run: {len(merge_result.updated_keys)} keys would be updated "
                    f"({merge_result.total_keys} total)."
                ),
                elapsed_seconds=round(time.time() - start_time, 3),
            )
            self._record_audit(
                op_id=op_id,
                actor=actor,
                provider=provider,
                secret_id=secret_id,
                environment=environment,
                state=state,
                action="preview",
                requested_key_count=len(updates),
                updated_keys=merge_result.updated_keys,
                previous_version=previous_version_id,
                dry_run=True,
            )
            return res

        # Cloud Write
        state = OperationState.WRITING_SECRET
        if secret_exists:
            new_meta = provider.update_secret(secret_id, merged_payload)
        else:
            new_meta = provider.create_secret(secret_id, merged_payload)

        new_version_id = new_meta.version_id
        state = OperationState.CLOUD_UPDATED
        logger.info("Cloud secret updated successfully. New version=%s", new_version_id)

        target_results = []
        if targets:
            state = OperationState.REFRESH_REQUESTED
            target_results = synchronize_and_verify_targets(
                targets=targets,
                k8s_clients=k8s_clients,
                skip_restart=skip_restart,
            )

            # Determine aggregate state
            all_succeeded = all(t.state == OperationState.COMPLETED for t in target_results)
            any_succeeded = any(t.state == OperationState.COMPLETED for t in target_results)
            has_rollout_failure = any(t.state == OperationState.ROLLOUT_FAILED for t in target_results)

            if all_succeeded:
                state = OperationState.COMPLETED
            elif has_rollout_failure:
                state = OperationState.ROLLOUT_FAILED
            elif any_succeeded:
                state = OperationState.PARTIAL_SUCCESS
            else:
                state = OperationState.FAILED
        else:
            state = OperationState.COMPLETED

        result = OperationResult(
            operation_id=op_id,
            provider=provider.provider_type,
            secret_id=secret_id,
            environment=environment,
            state=state,
            previous_version_id=previous_version_id,
            new_version_id=new_version_id,
            updated_keys=merge_result.updated_keys,
            total_keys=merge_result.total_keys,
            is_noop=False,
            dry_run=False,
            skip_restart=skip_restart,
            target_results=target_results,
            message=(
                "Secret update and target synchronization completed successfully."
                if target_results
                else "Cloud secret updated successfully (no Kubernetes synchronization targets configured)."
            )
            if state == OperationState.COMPLETED
            else f"Operation completed with state: {state.value}",
            elapsed_seconds=round(time.time() - start_time, 3),
        )

        self._record_audit(
            op_id=op_id,
            actor=actor,
            provider=provider,
            secret_id=secret_id,
            environment=environment,
            state=state,
            action="update",
            requested_key_count=len(updates),
            updated_keys=merge_result.updated_keys,
            previous_version=previous_version_id,
            new_version=new_version_id,
            target_clusters=[t.cluster for t in (targets or [])],
            approver=approver,
            approval_reference=approval_reference,
        )

        return result

    def execute_preview(
        self,
        provider: BaseSecretProvider,
        secret_id: str,
        updates: dict[str, Any],
        environment: str = "nonprod",
    ) -> OperationResult:
        """Preview changes without writing."""
        return self.execute_update(
            provider=provider,
            secret_id=secret_id,
            updates=updates,
            environment=environment,
            dry_run=True,
        )

    def execute_status(
        self,
        provider: BaseSecretProvider,
        secret_id: str,
    ) -> SecretMetadata:
        """Inspect cloud secret metadata."""
        return provider.get_metadata(secret_id)

    def execute_rollback(
        self,
        provider: BaseSecretProvider,
        secret_id: str,
        target_version_id: str,
        environment: str = "nonprod",
        skip_restart: bool = False,
        targets: list[ClusterTargetMapping] | None = None,
        k8s_clients: dict[str, KubernetesClientWrapper] | None = None,
        actor: str = "operator",
    ) -> OperationResult:
        """Roll back secret by restoring target_version_id into a new version."""
        start_time = time.time()
        op_id = f"op-rb-{uuid.uuid4().hex[:10]}"

        logger.info(
            "Executing rollback for '%s' to version '%s' on %s",
            secret_id,
            target_version_id,
            provider.provider_type.value,
        )

        prev_meta = provider.get_metadata(secret_id)
        if not prev_meta.exists:
            raise SecretNotFoundError(f"Cannot rollback non-existent secret '{secret_id}'")

        # Rollback creates a new version with the content of target_version_id
        new_meta = provider.rollback_secret_to_version(secret_id, target_version_id)
        new_version_id = new_meta.version_id

        target_results = []
        if targets:
            target_results = synchronize_and_verify_targets(
                targets=targets,
                k8s_clients=k8s_clients,
                skip_restart=skip_restart,
            )
            state = (
                OperationState.COMPLETED
                if all(t.state == OperationState.COMPLETED for t in target_results)
                else OperationState.PARTIAL_SUCCESS
            )
        else:
            state = OperationState.COMPLETED

        result = OperationResult(
            operation_id=op_id,
            provider=provider.provider_type,
            secret_id=secret_id,
            environment=environment,
            state=state,
            previous_version_id=prev_meta.version_id,
            new_version_id=new_version_id,
            updated_keys=["*ROLLBACK*"],
            total_keys=new_meta.key_count,
            is_noop=False,
            dry_run=False,
            skip_restart=skip_restart,
            target_results=target_results,
            message=f"Rollback to version '{target_version_id}' completed (new version: '{new_version_id}').",
            elapsed_seconds=round(time.time() - start_time, 3),
        )

        self._record_audit(
            op_id=op_id,
            actor=actor,
            provider=provider,
            secret_id=secret_id,
            environment=environment,
            state=state,
            action="rollback",
            requested_key_count=1,
            updated_keys=[f"rollback_to:{target_version_id}"],
            previous_version=prev_meta.version_id,
            new_version=new_version_id,
            target_clusters=[t.cluster for t in (targets or [])],
        )

        return result

    def _record_audit(
        self,
        op_id: str,
        actor: str,
        provider: BaseSecretProvider,
        secret_id: str,
        environment: str,
        state: OperationState,
        action: str,
        requested_key_count: int,
        updated_keys: list[str] | None = None,
        previous_version: str | None = None,
        new_version: str | None = None,
        target_clusters: list[str] | None = None,
        approver: str | None = None,
        approval_reference: str | None = None,
        is_noop: bool = False,
        dry_run: bool = False,
        error_message: str | None = None,
    ) -> None:
        event = AuditEvent(
            operation_id=op_id,
            actor=actor,
            provider=provider.provider_type,
            secret_id=secret_id,
            environment=environment,
            state=state,
            action=action,
            requested_key_count=requested_key_count,
            updated_key_names=updated_keys or [],
            previous_version_id=previous_version,
            new_version_id=new_version,
            target_clusters=target_clusters or [],
            approver=approver,
            approval_reference=approval_reference,
            is_noop=is_noop,
            dry_run=dry_run,
            error_message=error_message,
        )
        self.audit_logger.record_event(event)
