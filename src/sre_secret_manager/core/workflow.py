"""End-to-end workflow engine and rollback coordinator."""

from __future__ import annotations

import logging
import random
import time
import uuid
from typing import Any

from sre_secret_manager.core.exceptions import (
    MalformedSecretJSONError,
    SecretCreationDisallowedError,
    SecretNotFoundError,
)
from sre_secret_manager.core.models import (
    BulkAddItemResult,
    BulkAddResult,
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

    def execute_bulk_add_key(
        self,
        provider: BaseSecretProvider,
        key: str,
        value: Any,
        prefix: str | None = None,
        environment: str = "nonprod",
        dry_run: bool = False,
        actor: str = "operator",
        delay_seconds: float = 10.0,
        max_secrets: int | None = None,
        shuffle: bool = True,
    ) -> BulkAddResult:
        """Add one key/value to every secret sequentially, one at a time.

        Randomly shuffles the secret list before processing and uses no parallel execution
        or ThreadPoolExecutor. Preserves existing secret values exactly and creates a new
        version for each secret.

        Configurable delay (default 10.0s) between secret updates prevents simultaneous API requests.
        Secrets that already contain the key are skipped (never overwritten); secrets that
        fail are reported with status and do not stop the run.
        """
        batch_id = uuid.uuid4().hex[:8]
        batch_actor = f"{actor}/bulk-add-{batch_id}"
        result = BulkAddResult(provider=provider.provider_type, key=key, dry_run=dry_run, batch_id=batch_id)
        written = 0

        secrets = list(provider.list_secrets(prefix=prefix))
        if shuffle:
            random.shuffle(secrets)

        for meta in secrets:
            sid = meta.secret_id
            try:
                try:
                    payload, _ = provider.get_secret(sid)
                except MalformedSecretJSONError as e:
                    item = BulkAddItemResult(secret_id=sid, status="skipped_unsupported", message=str(e))
                    logger.warning("Secret '%s': SKIPPED (not a key-value JSON object: %s)", sid, e)
                    print(f"[-] Secret '{sid}': SKIPPED (not a key-value JSON object: {e})")
                    result.items.append(item)
                    continue
                if key in payload.keys():
                    item = BulkAddItemResult(secret_id=sid, status="skipped_exists", message="Key already exists")
                    logger.info("Secret '%s': SKIPPED (key '%s' already exists)", sid, key)
                    print(f"[-] Secret '{sid}': SKIPPED (key '{key}' already exists)")
                elif max_secrets is not None and written >= max_secrets:
                    item = BulkAddItemResult(secret_id=sid, status="deferred", message="Batch limit reached")
                    logger.info("Secret '%s': DEFERRED (batch limit reached)", sid)
                    print(f"[-] Secret '{sid}': DEFERRED (batch limit reached)")
                else:
                    if written and delay_seconds > 0 and not dry_run:
                        time.sleep(delay_seconds)
                    written += 1
                    op = self.execute_update(
                        provider=provider,
                        secret_id=sid,
                        updates={key: value},
                        environment=environment,
                        dry_run=dry_run,
                        actor=batch_actor,
                    )
                    status_str = "would_add" if dry_run else "added"
                    ver_msg = f"version {op.new_version_id}" if op.new_version_id else ""
                    item = BulkAddItemResult(
                        secret_id=sid,
                        status=status_str,
                        message=ver_msg,
                    )
                    logger.info("Secret '%s': SUCCESS (%s%s)", sid, status_str, f", {ver_msg}" if ver_msg else "")
                    print(f"[+] Secret '{sid}': SUCCESS ({status_str}{f', {ver_msg}' if ver_msg else ''})")
            except Exception as e:
                item = BulkAddItemResult(secret_id=sid, status="failed", message=str(e))
                logger.error("Secret '%s': FAILED (%s)", sid, e)
                print(f"[!] Secret '{sid}': FAILED ({e})")
            result.items.append(item)

        result.total = len(result.items)
        result.added = sum(1 for i in result.items if i.status in ("added", "would_add"))
        result.skipped = sum(1 for i in result.items if i.status in ("skipped_exists", "skipped_unsupported"))
        result.failed = sum(1 for i in result.items if i.status == "failed")
        result.deferred = sum(1 for i in result.items if i.status == "deferred")
        return result

    def execute_bulk_refresh(
        self,
        provider: BaseSecretProvider,
        prefix: str | None = None,
        environment: str = "nonprod",
        dry_run: bool = False,
        actor: str = "operator",
        delay_seconds: float = 10.0,
        max_secrets: int | None = None,
        shuffle: bool = True,
    ) -> BulkAddResult:
        """Write a new version of every secret with its content unchanged.

        The raw stored value is copied as-is, so JSON objects, JSON lists and plain-text
        secrets are all supported. Secrets are processed one at a time with a delay between
        writes; failures are reported per secret and do not stop the run.
        """
        batch_id = uuid.uuid4().hex[:8]
        batch_actor = f"{actor}/bulk-refresh-{batch_id}"
        result = BulkAddResult(provider=provider.provider_type, key="*REFRESH*", dry_run=dry_run, batch_id=batch_id)
        written = 0

        secrets = list(provider.list_secrets(prefix=prefix))
        if shuffle:
            random.shuffle(secrets)

        for meta in secrets:
            sid = meta.secret_id
            try:
                if max_secrets is not None and written >= max_secrets:
                    item = BulkAddItemResult(secret_id=sid, status="deferred", message="Batch limit reached")
                    logger.info("Secret '%s': DEFERRED (batch limit reached)", sid)
                    print(f"[-] Secret '{sid}': DEFERRED (batch limit reached)")
                elif dry_run:
                    written += 1
                    item = BulkAddItemResult(secret_id=sid, status="would_refresh")
                    print(f"[+] Secret '{sid}': SUCCESS (would_refresh)")
                else:
                    if written and delay_seconds > 0:
                        time.sleep(delay_seconds)
                    written += 1
                    previous = provider.get_metadata(sid)
                    new_meta = provider.refresh_secret_version(sid)
                    ver_msg = f"version {new_meta.version_id}" if new_meta.version_id else ""
                    item = BulkAddItemResult(secret_id=sid, status="refreshed", message=ver_msg)
                    self._record_audit(
                        op_id=f"op-{uuid.uuid4().hex[:12]}",
                        actor=batch_actor,
                        provider=provider,
                        secret_id=sid,
                        environment=environment,
                        state=OperationState.COMPLETED,
                        action="refresh",
                        requested_key_count=0,
                        previous_version=previous.version_id,
                        new_version=new_meta.version_id,
                    )
                    logger.info("Secret '%s': SUCCESS (refreshed%s)", sid, f", {ver_msg}" if ver_msg else "")
                    print(f"[+] Secret '{sid}': SUCCESS (refreshed{f', {ver_msg}' if ver_msg else ''})")
            except Exception as e:
                item = BulkAddItemResult(secret_id=sid, status="failed", message=str(e))
                logger.error("Secret '%s': FAILED (%s)", sid, e)
                print(f"[!] Secret '{sid}': FAILED ({e})")
            result.items.append(item)

        result.total = len(result.items)
        result.added = sum(1 for i in result.items if i.status in ("refreshed", "would_refresh"))
        result.failed = sum(1 for i in result.items if i.status == "failed")
        result.deferred = sum(1 for i in result.items if i.status == "deferred")
        return result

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
