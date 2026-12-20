"""Stakater Reloader opt-in validation and workload rollout verification."""

from __future__ import annotations

import logging
import time

from sre_secret_manager.core.exceptions import ReloaderRolloutError
from sre_secret_manager.core.models import WorkloadRolloutStatus, WorkloadTarget
from sre_secret_manager.kubernetes.client import KubernetesClientWrapper

logger = logging.getLogger("sre_secret_manager.kubernetes.rollout")


def verify_workload_reloader_opt_in(
    k8s_client: KubernetesClientWrapper,
    namespace: str,
    workload: WorkloadTarget,
    target_k8s_secret_name: str,
) -> bool:
    """Verify that the target workload has opted into Reloader for this Secret.

    Checks for either:
    1. 'secret.reloader.stakater.com/reload': '<target_k8s_secret_name>' (or comma-separated containing it)
    2. 'reloader.stakater.com/auto': 'true'
    """
    annotations: dict[str, str] = {}

    try:
        if workload.kind.lower() == "deployment":
            obj = k8s_client.apps_v1_api.read_namespaced_deployment(name=workload.name, namespace=namespace)
            annotations = (obj.metadata.annotations or {}) if getattr(obj, "metadata", None) else {}
        elif workload.kind.lower() == "statefulset":
            obj = k8s_client.apps_v1_api.read_namespaced_stateful_set(name=workload.name, namespace=namespace)
            annotations = (obj.metadata.annotations or {}) if getattr(obj, "metadata", None) else {}
        elif workload.kind.lower() == "daemonset":
            obj = k8s_client.apps_v1_api.read_namespaced_daemon_set(name=workload.name, namespace=namespace)
            annotations = (obj.metadata.annotations or {}) if getattr(obj, "metadata", None) else {}
        else:
            raise ReloaderRolloutError(f"Unsupported workload kind '{workload.kind}'")
    except Exception as e:
        raise ReloaderRolloutError(
            f"Failed to inspect workload {workload.kind}/{workload.name} in namespace '{namespace}': {e}"
        ) from e

    reload_val = annotations.get("secret.reloader.stakater.com/reload", "")
    auto_val = annotations.get("reloader.stakater.com/auto", "").lower()

    if auto_val == "true":
        return True

    if reload_val:
        secrets = [s.strip() for s in reload_val.split(",")]
        if target_k8s_secret_name in secrets:
            return True

    raise ReloaderRolloutError(
        f"Workload {workload.kind}/{workload.name} does not opt in to Reloader for secret '{target_k8s_secret_name}'"
    )


def wait_for_workload_rollout(
    k8s_client: KubernetesClientWrapper,
    namespace: str,
    workload: WorkloadTarget,
    timeout_seconds: float = 60.0,
    poll_interval: float = 0.5,
) -> WorkloadRolloutStatus:
    """Wait for Deployment, StatefulSet, or DaemonSet to complete its rollout and report ready replicas."""
    deadline = time.time() + timeout_seconds

    while time.time() < deadline:
        try:
            if workload.kind.lower() == "deployment":
                dep = k8s_client.apps_v1_api.read_namespaced_deployment(name=workload.name, namespace=namespace)
                spec = getattr(dep, "spec", None)
                status = getattr(dep, "status", None)
                desired = getattr(spec, "replicas", 1) or 1
                ready = getattr(status, "ready_replicas", 0) or 0
                updated = getattr(status, "updated_replicas", 0) or 0

                if ready == desired and updated == desired:
                    return WorkloadRolloutStatus(
                        kind="Deployment",
                        name=workload.name,
                        namespace=namespace,
                        desired_replicas=desired,
                        ready_replicas=ready,
                        updated_replicas=updated,
                        healthy=True,
                        message="Deployment rollout successfully verified.",
                    )

            elif workload.kind.lower() == "statefulset":
                sts = k8s_client.apps_v1_api.read_namespaced_stateful_set(name=workload.name, namespace=namespace)
                spec = getattr(sts, "spec", None)
                status = getattr(sts, "status", None)
                desired = getattr(spec, "replicas", 1) or 1
                ready = getattr(status, "ready_replicas", 0) or 0
                updated = getattr(status, "updated_replicas", 0) or 0

                if ready == desired and updated == desired:
                    return WorkloadRolloutStatus(
                        kind="StatefulSet",
                        name=workload.name,
                        namespace=namespace,
                        desired_replicas=desired,
                        ready_replicas=ready,
                        updated_replicas=updated,
                        healthy=True,
                        message="StatefulSet rollout successfully verified.",
                    )

            elif workload.kind.lower() == "daemonset":
                ds = k8s_client.apps_v1_api.read_namespaced_daemon_set(name=workload.name, namespace=namespace)
                status = getattr(ds, "status", None)
                desired = getattr(status, "desired_number_scheduled", 0) or 0
                ready = getattr(status, "number_ready", 0) or 0
                updated = getattr(status, "updated_number_scheduled", 0) or 0

                if ready == desired and updated == desired and desired > 0:
                    return WorkloadRolloutStatus(
                        kind="DaemonSet",
                        name=workload.name,
                        namespace=namespace,
                        desired_replicas=desired,
                        ready_replicas=ready,
                        updated_replicas=updated,
                        healthy=True,
                        message="DaemonSet rollout successfully verified.",
                    )

        except Exception as e:
            logger.debug(
                "Polling workload %s/%s in namespace %s: %s",
                workload.kind,
                workload.name,
                namespace,
                e,
            )

        time.sleep(poll_interval)

    raise ReloaderRolloutError(
        f"Timed out after {timeout_seconds}s waiting for {workload.kind}/{workload.name} "
        f"rollout in namespace '{namespace}'"
    )
