"""Target synchronization manager coordinating ESO refresh and Reloader rollout."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from sre_secret_manager.core.exceptions import ESOSyncError, ReloaderRolloutError
from sre_secret_manager.core.models import (
    ClusterTargetMapping,
    OperationState,
    TargetExecutionResult,
    WorkloadRolloutStatus,
)
from sre_secret_manager.kubernetes.client import KubernetesClientWrapper
from sre_secret_manager.kubernetes.external_secret import trigger_eso_refresh, verify_eso_sync
from sre_secret_manager.kubernetes.rollout import (
    verify_workload_reloader_opt_in,
    wait_for_workload_rollout,
)

logger = logging.getLogger("sre_secret_manager.kubernetes.sync")


def synchronize_and_verify_targets(
    targets: list[ClusterTargetMapping],
    k8s_clients: dict[str, KubernetesClientWrapper] | None = None,
    skip_restart: bool = False,
    timeout_seconds: float = 30.0,
) -> list[TargetExecutionResult]:
    """Execute ESO force-sync and workload rollout verification across all targets."""
    clients = k8s_clients or {}
    results: list[TargetExecutionResult] = []

    for target in targets:
        client_wrapper = clients.get(target.cluster) or KubernetesClientWrapper(context_name=target.cluster)
        res = TargetExecutionResult(
            cluster=target.cluster,
            namespace=target.namespace,
            external_secret_name=target.external_secret_name,
            target_k8s_secret_name=target.target_k8s_secret_name,
            state=OperationState.REFRESH_REQUESTED,
        )

        try:
            # 1. Trigger ESO refresh
            trigger_eso_refresh(
                k8s_client=client_wrapper,
                namespace=target.namespace,
                external_secret_name=target.external_secret_name,
            )

            # 2. Verify ESO synchronization and target Secret metadata
            res.state = OperationState.SYNCING
            synced = verify_eso_sync(
                k8s_client=client_wrapper,
                namespace=target.namespace,
                external_secret_name=target.external_secret_name,
                target_k8s_secret_name=target.target_k8s_secret_name,
                timeout_seconds=timeout_seconds,
            )
            res.synced = synced
            res.sync_time = datetime.now(UTC)
            res.state = OperationState.SYNCED

            # 3. Workload Reloader Rollout (if enabled and not skipped)
            if target.restart_enabled and not skip_restart and target.workloads:
                res.state = OperationState.ROLLOUT_IN_PROGRESS
                rollout_statuses: list[WorkloadRolloutStatus] = []

                for wl in target.workloads:
                    # Validate opt-in
                    verify_workload_reloader_opt_in(
                        k8s_client=client_wrapper,
                        namespace=target.namespace,
                        workload=wl,
                        target_k8s_secret_name=target.target_k8s_secret_name,
                    )
                    # Monitor rollout
                    status = wait_for_workload_rollout(
                        k8s_client=client_wrapper,
                        namespace=target.namespace,
                        workload=wl,
                        timeout_seconds=timeout_seconds * 2,
                    )
                    rollout_statuses.append(status)

                res.workloads_restarted = rollout_statuses
                res.state = OperationState.COMPLETED
            else:
                res.state = OperationState.COMPLETED

        except ESOSyncError as e:
            res.state = OperationState.FAILED
            res.error_message = str(e)
            logger.error("ESO sync failed for %s/%s: %s", target.namespace, target.external_secret_name, e)
        except ReloaderRolloutError as e:
            res.state = OperationState.ROLLOUT_FAILED
            res.error_message = str(e)
            logger.error(
                "Reloader rollout failed for %s/%s: %s",
                target.namespace,
                target.external_secret_name,
                e,
            )
        except Exception as e:
            res.state = OperationState.FAILED
            res.error_message = str(e)
            logger.error("Unexpected error syncing target %s: %s", target.cluster, e)

        results.append(res)

    return results
