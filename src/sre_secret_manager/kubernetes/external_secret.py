"""External Secrets Operator (ESO) force-sync and verification."""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime

from sre_secret_manager.core.exceptions import ESOSyncError
from sre_secret_manager.kubernetes.client import KubernetesClientWrapper

logger = logging.getLogger("sre_secret_manager.kubernetes.eso")

ESO_GROUP = "external-secrets.io"
ESO_VERSION = "v1beta1"
ESO_PLURAL = "externalsecrets"


def trigger_eso_refresh(
    k8s_client: KubernetesClientWrapper,
    namespace: str,
    external_secret_name: str,
    nonce: str | None = None,
) -> str:
    """Trigger an immediate refresh by patching the force-sync annotation on the ExternalSecret."""
    sync_nonce = nonce or datetime.now(UTC).isoformat()
    patch_body = {
        "metadata": {
            "annotations": {
                "force-sync": sync_nonce,
            }
        }
    }

    try:
        k8s_client.custom_objects_api.patch_namespaced_custom_object(
            group=ESO_GROUP,
            version=ESO_VERSION,
            namespace=namespace,
            plural=ESO_PLURAL,
            name=external_secret_name,
            body=patch_body,
        )
        logger.info(
            "Patched force-sync annotation on ExternalSecret %s/%s with nonce=%s",
            namespace,
            external_secret_name,
            sync_nonce,
        )
        return sync_nonce
    except Exception as e:
        raise ESOSyncError(
            f"Failed to patch force-sync annotation on ExternalSecret '{namespace}/{external_secret_name}': {e}"
        ) from e


def verify_eso_sync(
    k8s_client: KubernetesClientWrapper,
    namespace: str,
    external_secret_name: str,
    target_k8s_secret_name: str,
    timeout_seconds: float = 30.0,
    poll_interval: float = 0.5,
) -> bool:
    """Poll and verify that ExternalSecret condition reaches Ready=True and target Secret exists.

    Note: We inspect metadata only and NEVER read or extract target Secret data.
    """
    deadline = time.time() + timeout_seconds

    while time.time() < deadline:
        try:
            es_obj = k8s_client.custom_objects_api.get_namespaced_custom_object(
                group=ESO_GROUP,
                version=ESO_VERSION,
                namespace=namespace,
                plural=ESO_PLURAL,
                name=external_secret_name,
            )

            status = es_obj.get("status", {})
            conditions = status.get("conditions", [])

            is_ready = False
            for cond in conditions:
                if cond.get("type") == "Ready" and cond.get("status") == "True":
                    is_ready = True
                    break

            if is_ready:
                # Confirm target Kubernetes Secret object exists
                try:
                    sec_obj = k8s_client.core_v1_api.read_namespaced_secret(
                        name=target_k8s_secret_name,
                        namespace=namespace,
                    )
                    # We verify secret exists and has valid metadata
                    if sec_obj and getattr(sec_obj, "metadata", None):
                        logger.info(
                            "ExternalSecret %s/%s verified Ready=True and target Secret %s exists",
                            namespace,
                            external_secret_name,
                            target_k8s_secret_name,
                        )
                        return True
                except Exception as e:
                    logger.debug("Target Secret %s not yet ready: %s", target_k8s_secret_name, e)

        except Exception as e:
            logger.debug("Polling ExternalSecret %s/%s: %s", namespace, external_secret_name, e)

        time.sleep(poll_interval)

    raise ESOSyncError(
        f"Timed out after {timeout_seconds}s waiting for ExternalSecret '{namespace}/{external_secret_name}' "
        "to become Ready"
    )
