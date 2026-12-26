"""Domain models and data schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class CloudProvider(str, Enum):
    AWS = "aws"
    AZURE = "azure"


class OperationState(str, Enum):
    PENDING = "PENDING"
    VALIDATING = "VALIDATING"
    AUTHORIZED = "AUTHORIZED"
    LOCK_ACQUIRED = "LOCK_ACQUIRED"
    READING_SECRET = "READING_SECRET"
    MERGING = "MERGING"
    WRITING_SECRET = "WRITING_SECRET"
    CLOUD_UPDATED = "CLOUD_UPDATED"
    REFRESH_REQUESTED = "REFRESH_REQUESTED"
    SYNCING = "SYNCING"
    SYNCED = "SYNCED"
    ROLLOUT_IN_PROGRESS = "ROLLOUT_IN_PROGRESS"
    COMPLETED = "COMPLETED"

    FAILED = "FAILED"
    PARTIAL_SUCCESS = "PARTIAL_SUCCESS"
    TIMED_OUT = "TIMED_OUT"
    ROLLOUT_FAILED = "ROLLOUT_FAILED"


class SecretMetadata(BaseModel):
    """Metadata describing a cloud secret (never secret payload)."""

    model_config = ConfigDict(frozen=True)

    secret_id: str
    provider: CloudProvider
    exists: bool = True
    version_id: str | None = None
    created_date: datetime | None = None
    staging_labels: list[str] = Field(default_factory=list)
    tags: dict[str, str] = Field(default_factory=dict)
    key_count: int = 0
    content_type: str | None = None


class SecretVersionInfo(BaseModel):
    """Metadata for a historical version of a cloud secret."""

    model_config = ConfigDict(frozen=True)

    version_id: str
    created_date: datetime | None = None
    staging_labels: list[str] = Field(default_factory=list)
    is_current: bool = False


class WorkloadTarget(BaseModel):
    """A Kubernetes workload managed by Stakater Reloader."""

    model_config = ConfigDict(frozen=True)

    kind: str = "Deployment"  # Deployment, StatefulSet, DaemonSet
    name: str
    expected_reloader_annotation: str = "secret.reloader.stakater.com/reload"


class ClusterTargetMapping(BaseModel):
    """Kubernetes ESO & Workload target specification for a secret."""

    model_config = ConfigDict(frozen=True)

    cluster: str
    namespace: str
    external_secret_name: str
    target_k8s_secret_name: str
    restart_enabled: bool = True
    workloads: list[WorkloadTarget] = Field(default_factory=list)


class SecretMappingConfig(BaseModel):
    """Configuration mapping a cloud secret to one or more Kubernetes cluster targets."""

    model_config = ConfigDict(frozen=True)

    secret_id: str
    provider: CloudProvider
    environment: str = "nonprod"
    vault_url: str | None = None  # Required for Azure Key Vault
    region: str | None = None  # Optional for AWS
    targets: list[ClusterTargetMapping] = Field(default_factory=list)


class WorkloadRolloutStatus(BaseModel):
    """Rollout status of an individual workload."""

    kind: str
    name: str
    namespace: str
    desired_replicas: int = 0
    ready_replicas: int = 0
    updated_replicas: int = 0
    healthy: bool = False
    message: str = ""


class TargetExecutionResult(BaseModel):
    """Execution status for a single cluster target."""

    cluster: str
    namespace: str
    external_secret_name: str
    target_k8s_secret_name: str
    synced: bool = False
    sync_time: datetime | None = None
    workloads_restarted: list[WorkloadRolloutStatus] = Field(default_factory=list)
    state: OperationState = OperationState.PENDING
    error_message: str | None = None


class OperationResult(BaseModel):
    """Comprehensive operation result containing metadata only."""

    operation_id: str
    provider: CloudProvider
    secret_id: str
    environment: str = "nonprod"
    state: OperationState
    previous_version_id: str | None = None
    new_version_id: str | None = None
    updated_keys: list[str] = Field(default_factory=list)
    total_keys: int = 0
    is_noop: bool = False
    dry_run: bool = False
    skip_restart: bool = False
    target_results: list[TargetExecutionResult] = Field(default_factory=list)
    message: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    elapsed_seconds: float = 0.0


class BulkAddItemResult(BaseModel):
    """Outcome of adding a key to one secret during a bulk operation."""

    secret_id: str
    status: str  # "added", "would_add", "skipped_exists", "skipped_unsupported", "refreshed", "would_refresh", "deferred", "failed"
    message: str = ""


class BulkAddResult(BaseModel):
    """Aggregate result of adding one key/value to every secret in a region/vault."""

    provider: CloudProvider
    key: str
    dry_run: bool = False
    batch_id: str = ""
    total: int = 0
    added: int = 0
    skipped: int = 0
    deferred: int = 0
    failed: int = 0
    items: list[BulkAddItemResult] = Field(default_factory=list)


class AzureResourceGroup(BaseModel):
    """Discovered Azure Resource Group."""

    model_config = ConfigDict(frozen=True)

    name: str
    subscription_id: str = ""
    location: str = ""
    id: str = ""


class AzureKeyVaultInfo(BaseModel):
    """Discovered Azure Key Vault resource."""

    model_config = ConfigDict(frozen=True)

    name: str
    vault_url: str
    resource_group: str
    subscription_id: str = ""
    location: str = ""
    id: str = ""


class VaultValidationResult(BaseModel):
    """Result of Key Vault access and permission validation."""

    model_config = ConfigDict(frozen=True)

    valid: bool
    vault_url: str
    message: str
    secret_count: int | None = None


class PolicyConfig(BaseModel):
    """Policy rules governing secret operations."""

    allow_create_if_missing: dict[str, bool] = Field(default_factory=lambda: {"nonprod": True, "prod": False})
    require_production_confirmation: bool = True
    max_secret_size_bytes: int = 65536
    disallowed_key_patterns: list[str] = Field(default_factory=lambda: [r"^__.*", r".*\s+.*"])
