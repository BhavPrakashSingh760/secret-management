"""Unit tests for Kubernetes ESO force-sync and Reloader rollout verification."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from sre_secret_manager.core.exceptions import ESOSyncError, ReloaderRolloutError
from sre_secret_manager.core.models import (
    ClusterTargetMapping,
    OperationState,
    WorkloadTarget,
)
from sre_secret_manager.kubernetes.client import KubernetesClientWrapper
from sre_secret_manager.kubernetes.external_secret import trigger_eso_refresh, verify_eso_sync
from sre_secret_manager.kubernetes.rollout import (
    verify_workload_reloader_opt_in,
    wait_for_workload_rollout,
)
from sre_secret_manager.kubernetes.sync_manager import synchronize_and_verify_targets


def test_trigger_eso_refresh_patches_annotation() -> None:
    mock_custom_api = MagicMock()
    k8s_client = KubernetesClientWrapper(
        custom_objects_api=mock_custom_api,
        core_v1_api=MagicMock(),
        apps_v1_api=MagicMock(),
    )

    nonce = trigger_eso_refresh(k8s_client, "payments", "db-es", nonce="nonce-12345")
    assert nonce == "nonce-12345"

    mock_custom_api.patch_namespaced_custom_object.assert_called_once()
    kwargs = mock_custom_api.patch_namespaced_custom_object.call_args[1]
    assert kwargs["group"] == "external-secrets.io"
    assert kwargs["namespace"] == "payments"
    assert kwargs["name"] == "db-es"
    assert kwargs["body"]["metadata"]["annotations"]["force-sync"] == "nonce-12345"


def test_verify_eso_sync_success() -> None:
    mock_custom_api = MagicMock()
    mock_custom_api.get_namespaced_custom_object.return_value = {
        "status": {
            "conditions": [
                {"type": "Ready", "status": "True"},
            ]
        }
    }
    mock_core_api = MagicMock()
    mock_secret = MagicMock()
    mock_secret.metadata.resource_version = "1002"
    mock_core_api.read_namespaced_secret.return_value = mock_secret

    k8s_client = KubernetesClientWrapper(
        custom_objects_api=mock_custom_api,
        core_v1_api=mock_core_api,
        apps_v1_api=MagicMock(),
    )

    synced = verify_eso_sync(
        k8s_client,
        namespace="payments",
        external_secret_name="db-es",
        target_k8s_secret_name="db-credentials",
        timeout_seconds=2.0,
    )
    assert synced is True


def test_verify_eso_sync_timeout_raises() -> None:
    mock_custom_api = MagicMock()
    mock_custom_api.get_namespaced_custom_object.return_value = {
        "status": {
            "conditions": [
                {"type": "Ready", "status": "False"},
            ]
        }
    }

    k8s_client = KubernetesClientWrapper(
        custom_objects_api=mock_custom_api,
        core_v1_api=MagicMock(),
        apps_v1_api=MagicMock(),
    )

    with pytest.raises(ESOSyncError, match="Timed out"):
        verify_eso_sync(
            k8s_client,
            namespace="payments",
            external_secret_name="db-es",
            target_k8s_secret_name="db-credentials",
            timeout_seconds=0.2,
            poll_interval=0.05,
        )


def test_verify_workload_reloader_opt_in_success() -> None:
    mock_apps_api = MagicMock()
    mock_dep = MagicMock()
    mock_dep.metadata.annotations = {"secret.reloader.stakater.com/reload": "db-credentials, other-secret"}
    mock_apps_api.read_namespaced_deployment.return_value = mock_dep

    k8s_client = KubernetesClientWrapper(apps_v1_api=mock_apps_api)
    wl = WorkloadTarget(kind="Deployment", name="payment-svc")

    opted_in = verify_workload_reloader_opt_in(k8s_client, "payments", wl, "db-credentials")
    assert opted_in is True


def test_verify_workload_reloader_opt_in_missing_raises() -> None:
    mock_apps_api = MagicMock()
    mock_dep = MagicMock()
    mock_dep.metadata.annotations = {"some.other/annotation": "true"}
    mock_apps_api.read_namespaced_deployment.return_value = mock_dep

    k8s_client = KubernetesClientWrapper(apps_v1_api=mock_apps_api)
    wl = WorkloadTarget(kind="Deployment", name="unconfigured-svc")

    with pytest.raises(ReloaderRolloutError, match="does not opt in to Reloader"):
        verify_workload_reloader_opt_in(k8s_client, "payments", wl, "db-credentials")


def test_wait_for_workload_rollout_success() -> None:
    mock_apps_api = MagicMock()
    mock_dep = MagicMock()
    mock_dep.spec.replicas = 3
    mock_dep.status.ready_replicas = 3
    mock_dep.status.updated_replicas = 3
    mock_apps_api.read_namespaced_deployment.return_value = mock_dep

    k8s_client = KubernetesClientWrapper(apps_v1_api=mock_apps_api)
    wl = WorkloadTarget(kind="Deployment", name="payment-svc")

    status = wait_for_workload_rollout(k8s_client, "payments", wl, timeout_seconds=2.0)
    assert status.healthy is True
    assert status.ready_replicas == 3


def test_synchronize_and_verify_targets_end_to_end() -> None:
    mock_custom_api = MagicMock()
    mock_custom_api.get_namespaced_custom_object.return_value = {
        "status": {"conditions": [{"type": "Ready", "status": "True"}]}
    }
    mock_core_api = MagicMock()
    mock_core_api.read_namespaced_secret.return_value = MagicMock()

    mock_apps_api = MagicMock()
    mock_dep = MagicMock()
    mock_dep.metadata.annotations = {"secret.reloader.stakater.com/reload": "db-secret"}
    mock_dep.spec.replicas = 2
    mock_dep.status.ready_replicas = 2
    mock_dep.status.updated_replicas = 2
    mock_apps_api.read_namespaced_deployment.return_value = mock_dep

    k8s_client = KubernetesClientWrapper(
        custom_objects_api=mock_custom_api,
        core_v1_api=mock_core_api,
        apps_v1_api=mock_apps_api,
    )

    target = ClusterTargetMapping(
        cluster="eks-nonprod",
        namespace="payments",
        external_secret_name="db-es",
        target_k8s_secret_name="db-secret",
        restart_enabled=True,
        workloads=[WorkloadTarget(kind="Deployment", name="pay-service")],
    )

    results = synchronize_and_verify_targets(
        targets=[target],
        k8s_clients={"eks-nonprod": k8s_client},
        timeout_seconds=2.0,
    )

    assert len(results) == 1
    assert results[0].state == OperationState.COMPLETED
    assert results[0].synced is True
    assert len(results[0].workloads_restarted) == 1
    assert results[0].workloads_restarted[0].healthy is True
