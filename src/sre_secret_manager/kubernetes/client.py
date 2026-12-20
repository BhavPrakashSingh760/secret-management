"""Kubernetes API client wrapper."""

from __future__ import annotations

import logging
from typing import Any

from kubernetes import client, config

logger = logging.getLogger("sre_secret_manager.kubernetes")


class KubernetesClientWrapper:
    """Wrapper managing Kubernetes API clients for target clusters."""

    def __init__(
        self,
        context_name: str | None = None,
        custom_objects_api: Any | None = None,
        core_v1_api: Any | None = None,
        apps_v1_api: Any | None = None,
    ) -> None:
        self.context_name = context_name
        self._custom_objects_api = custom_objects_api
        self._core_v1_api = core_v1_api
        self._apps_v1_api = apps_v1_api

    def _init_clients_if_needed(self) -> None:
        if self._core_v1_api is not None or self._apps_v1_api is not None or self._custom_objects_api is not None:
            return
        try:
            if self.context_name:
                config.load_kube_config(context=self.context_name)  # type: ignore[no-untyped-call]
            else:
                try:
                    config.load_incluster_config()  # type: ignore[no-untyped-call]
                except config.ConfigException:
                    config.load_kube_config()  # type: ignore[no-untyped-call]
            self._custom_objects_api = client.CustomObjectsApi()
            self._core_v1_api = client.CoreV1Api()
            self._apps_v1_api = client.AppsV1Api()
        except Exception as e:
            logger.warning("Could not initialize real Kubernetes clients: %s", e)

    @property
    def custom_objects_api(self) -> Any:
        self._init_clients_if_needed()
        return self._custom_objects_api

    @property
    def core_v1_api(self) -> Any:
        self._init_clients_if_needed()
        return self._core_v1_api

    @property
    def apps_v1_api(self) -> Any:
        self._init_clients_if_needed()
        return self._apps_v1_api
