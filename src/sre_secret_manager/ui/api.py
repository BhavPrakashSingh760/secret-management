# ruff: noqa: E501
"""FastAPI backend and embedded Single-Page SRE UI using active CLI credentials."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from sre_secret_manager.core.exceptions import NonObjectSecretError, SRESecretError
from sre_secret_manager.core.models import (
    AzureKeyVaultInfo,
    AzureResourceGroup,
    BulkAddResult,
    CloudProvider,
    ClusterTargetMapping,
    OperationResult,
    SecretMetadata,
    SecretVersionInfo,
    VaultValidationResult,
    WorkloadTarget,
)
from sre_secret_manager.core.workflow import SecretWorkflowEngine
from sre_secret_manager.kubernetes.client import KubernetesClientWrapper
from sre_secret_manager.providers.azure.discovery import AzureDiscoveryService
from sre_secret_manager.providers.factory import get_provider

logger = logging.getLogger("sre_secret_manager.ui")

app = FastAPI(
    title="SRE Secret Manager Local Portal",
    description="Local web UI utilizing your active cloud CLI credentials.",
    version="0.1.0",
)


class NoCacheMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        return response


app.add_middleware(NoCacheMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class KeyInspectionResponse(BaseModel):
    secret_id: str
    provider: CloudProvider
    exists: bool
    version_id: str | None = None
    created_date: str | None = None
    existing_keys: list[str] = Field(default_factory=list)
    values: dict[str, Any] = Field(default_factory=dict)
    raw_document: Any | None = None  # set for non key-value secrets (e.g. JSON list); read-only


class ValidateVaultRequest(BaseModel):
    vault_url: str


class UpdateSecretRequest(BaseModel):
    provider: str
    secret_id: str
    updates: dict[str, Any]
    vault_url: str | None = None
    region: str | None = None
    environment: str = "nonprod"
    dry_run: bool = False
    skip_restart: bool = False
    k8s_context: str | None = None
    eso_namespace: str | None = None
    eso_name: str | None = None
    target_k8s_secret: str | None = None
    workload_namespace: str | None = None
    workload_name: str | None = None
    workload_type: str = "deployment"


class BulkRefreshRequest(BaseModel):
    provider: str
    vault_url: str | None = None
    region: str | None = None
    prefix: str | None = None
    environment: str = "nonprod"
    dry_run: bool = False
    delay_seconds: float = Field(10.0, ge=0, le=60)
    max_secrets: int | None = Field(None, ge=1)


class BulkAddKeyRequest(BaseModel):
    provider: str
    key: str
    value: str
    vault_url: str | None = None
    region: str | None = None
    prefix: str | None = None
    environment: str = "nonprod"
    dry_run: bool = False
    delay_seconds: float = Field(10.0, ge=0, le=60)
    max_secrets: int | None = Field(None, ge=1)


class RollbackRequest(BaseModel):
    provider: str
    secret_id: str
    target_version_id: str
    vault_url: str | None = None
    region: str | None = None
    environment: str = "nonprod"
    skip_restart: bool = False
    k8s_context: str | None = None
    eso_namespace: str | None = None
    eso_name: str | None = None
    target_k8s_secret: str | None = None
    workload_namespace: str | None = None
    workload_name: str | None = None
    workload_type: str = "deployment"


azure_discovery = AzureDiscoveryService()


@app.get("/api/azure/resource-groups", response_model=list[AzureResourceGroup])
def api_list_azure_resource_groups(refresh: bool = Query(False)) -> list[AzureResourceGroup]:
    """Discover all accessible Azure Resource Groups using authenticated credentials."""
    try:
        return azure_discovery.list_resource_groups(refresh=refresh)
    except SRESecretError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        logger.error("Failed to discover Azure Resource Groups: %s", e)
        raise HTTPException(status_code=500, detail=f"Azure Resource Group discovery failed: {e}") from e


@app.get("/api/azure/key-vaults", response_model=list[AzureKeyVaultInfo])
def api_list_azure_key_vaults(
    resource_group: str = Query(..., description="Azure Resource Group name"),
    subscription_id: str | None = Query(None, description="Optional subscription ID"),
    refresh: bool = Query(False),
) -> list[AzureKeyVaultInfo]:
    """Fetch all Key Vaults belonging to the specified Resource Group."""
    try:
        return azure_discovery.list_key_vaults(
            resource_group=resource_group,
            subscription_id=subscription_id,
            refresh=refresh,
        )
    except SRESecretError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        logger.error("Failed to discover Key Vaults in RG '%s': %s", resource_group, e)
        raise HTTPException(status_code=500, detail=f"Key Vault discovery failed: {e}") from e


@app.post("/api/azure/validate-vault", response_model=VaultValidationResult)
def api_validate_azure_vault(req: ValidateVaultRequest) -> VaultValidationResult:
    """Validate authenticated access and permissions on the Key Vault."""
    try:
        return azure_discovery.validate_vault_access(vault_url=req.vault_url)
    except SRESecretError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        logger.error("Key Vault validation error for '%s': %s", req.vault_url, e)
        raise HTTPException(status_code=500, detail=f"Key Vault validation failed: {e}") from e


@app.get("/api/secrets", response_model=list[SecretMetadata])
def api_list_secrets(
    provider: str = Query(..., description="aws or azure"),
    region: str | None = Query(None, description="AWS region"),
    vault_url: str | None = Query(None, description="Azure Key Vault URL"),
    prefix: str | None = Query(None, description="Filter prefix"),
    max_results: int | None = Query(None, ge=1, description="Optional maximum number of secrets"),
) -> list[SecretMetadata]:
    """Discover available secrets using operator's active CLI login."""
    try:
        prov = get_provider(provider_type=provider, vault_url=vault_url, region_name=region)
        return prov.list_secrets(prefix=prefix, max_results=max_results)
    except SRESecretError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        logger.error("Failed to list secrets: %s", e)
        raise HTTPException(status_code=500, detail=f"Cloud provider error: {e}") from e


@app.get("/api/secrets/search-by-key", response_model=list[str])
def api_search_secrets_by_key(
    provider: str = Query(..., description="aws or azure"),
    key_name: str = Query(..., description="Key name(s) to find across all secrets (comma-separated for multiple)"),
    region: str | None = Query(None, description="AWS region"),
    vault_url: str | None = Query(None, description="Azure Key Vault URL"),
    prefix: str | None = Query(None, description="Optional secret prefix"),
) -> list[str]:
    """Find all secrets containing any of the given JSON key names."""
    try:
        prov = get_provider(provider_type=provider, vault_url=vault_url, region_name=region)
        return prov.search_secrets_by_key(key_name=key_name, prefix=prefix)
    except SRESecretError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        logger.error("Failed to search secrets by key '%s': %s", key_name, e)
        raise HTTPException(status_code=500, detail=f"Search failed: {e}") from e


@app.get("/api/secrets/search-by-value", response_model=list[str])
def api_search_secrets_by_value(
    provider: str = Query(..., description="aws or azure"),
    value: str = Query(..., description="Value to find across all secrets"),
    region: str | None = Query(None, description="AWS region"),
    vault_url: str | None = Query(None, description="Azure Key Vault URL"),
    prefix: str | None = Query(None, description="Optional secret prefix"),
) -> list[str]:
    """Find all secrets containing a specific JSON value."""
    try:
        prov = get_provider(provider_type=provider, vault_url=vault_url, region_name=region)
        return prov.search_secrets_by_value(value=value, prefix=prefix)
    except SRESecretError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        logger.error("Failed to search secrets by value: %s", e)
        raise HTTPException(status_code=500, detail=f"Search failed: {e}") from e


@app.get("/api/secret/inspect", response_model=KeyInspectionResponse)
def api_inspect_secret_keys(
    provider: str = Query(...),
    secret_id: str = Query(...),
    region: str | None = Query(None),
    vault_url: str | None = Query(None),
) -> KeyInspectionResponse:
    """Inspect existing secret metadata and list key names (values remain masked)."""
    try:
        prov = get_provider(provider_type=provider, vault_url=vault_url, region_name=region)
        payload, meta = prov.get_secret(secret_id)
        raw_dict = payload.get_raw_data_unmasked_for_cloud_write()
        return KeyInspectionResponse(
            secret_id=secret_id,
            provider=prov.provider_type,
            exists=meta.exists,
            version_id=meta.version_id,
            created_date=str(meta.created_date) if meta.created_date else None,
            existing_keys=sorted(payload.keys()),
            values=raw_dict,
        )
    except NonObjectSecretError as e:
        return KeyInspectionResponse(
            secret_id=secret_id,
            provider=CloudProvider(provider.lower()),
            exists=True,
            raw_document=e.document,
        )
    except SRESecretError as e:
        # Check if it was just not found (new secret)
        if "not found" in str(e).lower():
            p_enum = CloudProvider(provider.lower())
            return KeyInspectionResponse(
                secret_id=secret_id,
                provider=p_enum,
                exists=False,
                existing_keys=[],
            )
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error reading secret: {e}") from e


@app.get("/api/secret/versions", response_model=list[SecretVersionInfo])
def api_list_secret_versions(
    provider: str = Query(...),
    secret_id: str = Query(...),
    region: str | None = Query(None),
    vault_url: str | None = Query(None),
) -> list[SecretVersionInfo]:
    """List historical versions of a secret sorted from most recent to oldest."""
    try:
        prov = get_provider(provider_type=provider, vault_url=vault_url, region_name=region)
        return prov.list_secret_versions(secret_id)
    except SRESecretError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list versions: {e}") from e


@app.post("/api/secret/preview", response_model=OperationResult)
def api_preview_secret(req: UpdateSecretRequest) -> OperationResult:
    """Compute dry-run merge and return updated vs preserved keys."""
    try:
        prov = get_provider(
            provider_type=req.provider,
            vault_url=req.vault_url,
            region_name=req.region,
        )
        engine = SecretWorkflowEngine()
        return engine.execute_preview(
            provider=prov,
            secret_id=req.secret_id,
            updates=req.updates,
            environment=req.environment,
        )
    except SRESecretError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Preview error: {e}") from e


@app.post("/api/secret/update", response_model=OperationResult)
def api_update_secret(req: UpdateSecretRequest) -> OperationResult:
    """Perform safe shallow JSON merge, write new cloud version, and trigger ESO/Reloader."""
    try:
        prov = get_provider(
            provider_type=req.provider,
            vault_url=req.vault_url,
            region_name=req.region,
        )

        targets: list[ClusterTargetMapping] = []
        k8s_clients: dict[str, KubernetesClientWrapper] = {}
        if req.eso_name and req.eso_namespace:
            wl = (
                [WorkloadTarget(kind=req.workload_type.capitalize(), name=req.workload_name)]
                if req.workload_name
                else []
            )
            ctx = req.k8s_context or "default"
            targets.append(
                ClusterTargetMapping(
                    cluster=ctx,
                    namespace=req.eso_namespace,
                    external_secret_name=req.eso_name,
                    target_k8s_secret_name=req.target_k8s_secret or req.eso_name,
                    restart_enabled=bool(req.workload_name),
                    workloads=wl,
                )
            )
            k8s_clients[ctx] = KubernetesClientWrapper(context_name=req.k8s_context)

        engine = SecretWorkflowEngine()
        return engine.execute_update(
            provider=prov,
            secret_id=req.secret_id,
            updates=req.updates,
            environment=req.environment,
            dry_run=req.dry_run,
            skip_restart=req.skip_restart,
            targets=targets if targets else None,
            k8s_clients=k8s_clients if k8s_clients else None,
            actor="web-ui-operator",
        )
    except SRESecretError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Update failed: {e}") from e


@app.post("/api/secrets/bulk-add-key", response_model=BulkAddResult)
def api_bulk_add_key(req: BulkAddKeyRequest) -> BulkAddResult:
    """Add one key/value to every secret in the selected AWS region / Azure Key Vault (existing keys skipped)."""
    try:
        prov = get_provider(provider_type=req.provider, vault_url=req.vault_url, region_name=req.region)
        return SecretWorkflowEngine().execute_bulk_add_key(
            provider=prov,
            key=req.key,
            value=req.value,
            prefix=req.prefix,
            environment=req.environment,
            dry_run=req.dry_run,
            actor="web-ui-operator",
            delay_seconds=req.delay_seconds,
            max_secrets=req.max_secrets,
        )
    except SRESecretError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Bulk add failed: {e}") from e


@app.post("/api/secrets/bulk-refresh", response_model=BulkAddResult)
def api_bulk_refresh(req: BulkRefreshRequest) -> BulkAddResult:
    """Write a new version (same content) of every secret in the selected AWS region / Azure Key Vault."""
    try:
        prov = get_provider(provider_type=req.provider, vault_url=req.vault_url, region_name=req.region)
        return SecretWorkflowEngine().execute_bulk_refresh(
            provider=prov,
            prefix=req.prefix,
            environment=req.environment,
            dry_run=req.dry_run,
            actor="web-ui-operator",
            delay_seconds=req.delay_seconds,
            max_secrets=req.max_secrets,
        )
    except SRESecretError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Bulk refresh failed: {e}") from e


@app.post("/api/secret/rollback", response_model=OperationResult)
def api_rollback_secret(req: RollbackRequest) -> OperationResult:
    """Rollback cloud secret to target version and re-sync."""
    try:
        prov = get_provider(
            provider_type=req.provider,
            vault_url=req.vault_url,
            region_name=req.region,
        )

        targets: list[ClusterTargetMapping] = []
        k8s_clients: dict[str, KubernetesClientWrapper] = {}
        if req.eso_name and req.eso_namespace:
            wl = (
                [WorkloadTarget(kind=req.workload_type.capitalize(), name=req.workload_name)]
                if req.workload_name
                else []
            )
            ctx = req.k8s_context or "default"
            targets.append(
                ClusterTargetMapping(
                    cluster=ctx,
                    namespace=req.eso_namespace,
                    external_secret_name=req.eso_name,
                    target_k8s_secret_name=req.target_k8s_secret or req.eso_name,
                    restart_enabled=bool(req.workload_name),
                    workloads=wl,
                )
            )
            k8s_clients[ctx] = KubernetesClientWrapper(context_name=req.k8s_context)

        engine = SecretWorkflowEngine()
        return engine.execute_rollback(
            provider=prov,
            secret_id=req.secret_id,
            target_version_id=req.target_version_id,
            environment=req.environment,
            skip_restart=req.skip_restart,
            targets=targets if targets else None,
            k8s_clients=k8s_clients if k8s_clients else None,
            actor="web-ui-operator",
        )
    except SRESecretError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Rollback failed: {e}") from e


@app.get("/", response_class=HTMLResponse)
def serve_ui_portal() -> str:
    """Serve embedded modern SRE Secret Management Portal with interactive forms."""
    return UI_HTML_DOCUMENT


UI_HTML_DOCUMENT = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Cache-Control" content="no-cache, no-store, must-revalidate" />
  <meta http-equiv="Pragma" content="no-cache" />
  <meta http-equiv="Expires" content="0" />
  <title>SRE Secret Management Portal</title>
  <style>
    :root {
      --bg: #090d16;
      --card-bg: #111827;
      --card-bg-elevated: #162032;
      --border: #232f42;
      --border-focus: #38bdf8;
      --border-hover: #334155;
      --text: #cbd5e1;
      --text-bright: #f8fafc;
      --heading: #ffffff;
      --primary: #10b981;
      --primary-hover: #059669;
      --primary-gradient: linear-gradient(135deg, #10b981 0%, #059669 100%);
      --accent: #38bdf8;
      --accent-gradient: linear-gradient(135deg, #38bdf8 0%, #0284c7 100%);
      --danger: #f43f5e;
      --warning: #f59e0b;
      --muted: #64748b;
      --input-bg: #0b111e;
      --input-focus-bg: #0d1526;
      --shadow-sm: 0 1px 3px rgba(0, 0, 0, 0.3);
      --shadow-md: 0 4px 16px -2px rgba(0, 0, 0, 0.45);
      --shadow-lg: 0 12px 30px -4px rgba(0, 0, 0, 0.6);
      --radius-sm: 6px;
      --radius-md: 8px;
      --radius-lg: 12px;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    
    body {
      background: radial-gradient(circle at 50% 0%, #131c31 0%, var(--bg) 70%);
      color: var(--text);
      min-height: 100vh;
      padding: 28px 20px;
      -webkit-font-smoothing: antialiased;
    }

    .container { max-width: 1140px; margin: 0 auto; }

    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 24px;
      padding: 16px 20px;
      background: rgba(17, 24, 39, 0.7);
      backdrop-filter: blur(12px);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-md);
    }

    .brand-group { display: flex; align-items: center; gap: 14px; }
    .brand-icon {
      width: 40px;
      height: 40px;
      background: linear-gradient(135deg, #1e293b, #0f172a);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 20px;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.1);
    }

    h1 {
      color: var(--heading);
      font-size: 20px;
      font-weight: 700;
      letter-spacing: -0.02em;
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .badge {
      background: rgba(56, 189, 248, 0.1);
      border: 1px solid rgba(56, 189, 248, 0.3);
      padding: 3px 8px;
      border-radius: 20px;
      font-size: 11px;
      font-weight: 600;
      color: var(--accent);
      letter-spacing: 0.02em;
    }

    .header-p { font-size: 12.5px; color: var(--muted); margin-top: 2px; }

    .auth-status {
      font-size: 12px;
      font-weight: 600;
      color: #34d399;
      background: rgba(16, 185, 129, 0.1);
      border: 1px solid rgba(16, 185, 129, 0.25);
      padding: 6px 12px;
      border-radius: 20px;
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: #10b981;
      box-shadow: 0 0 8px #10b981;
      display: inline-block;
      animation: pulse 2s infinite ease-in-out;
    }

    @keyframes pulse {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.5; transform: scale(0.85); }
    }

    .grid { display: grid; grid-template-columns: 340px 1fr; gap: 24px; align-items: start; }

    .card {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 22px;
      box-shadow: var(--shadow-lg);
      position: relative;
      overflow: hidden;
    }

    .card::before {
      content: "";
      position: absolute;
      top: 0;
      left: 0;
      right: 0;
      height: 2px;
      background: linear-gradient(90deg, transparent, rgba(56, 189, 248, 0.3), transparent);
    }

    .card h2 {
      color: var(--heading);
      font-size: 14px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      margin-bottom: 16px;
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .step-pill {
      background: var(--border);
      color: var(--accent);
      font-size: 11px;
      width: 20px;
      height: 20px;
      border-radius: 50%;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-weight: 700;
    }

    label {
      display: block;
      font-size: 11px;
      color: var(--muted);
      margin-bottom: 6px;
      text-transform: uppercase;
      font-weight: 700;
      letter-spacing: 0.05em;
    }

    input, select, textarea {
      width: 100%;
      background: var(--input-bg);
      border: 1px solid var(--border);
      color: var(--text-bright);
      padding: 9px 12px;
      border-radius: var(--radius-md);
      font-size: 13.5px;
      margin-bottom: 14px;
      transition: all 0.15s ease;
      outline: none;
    }

    input:focus, select:focus, textarea:focus {
      border-color: var(--border-focus);
      background: var(--input-focus-bg);
      box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.15);
    }

    select option, select optgroup { background: #111827; color: var(--text-bright); }

    .btn {
      background: var(--primary-gradient);
      color: #ffffff;
      border: 1px solid rgba(255, 255, 255, 0.1);
      padding: 10px 18px;
      border-radius: var(--radius-md);
      font-size: 13.5px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.15s ease;
      box-shadow: 0 2px 8px rgba(16, 185, 129, 0.25);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
    }

    .btn:hover {
      background: linear-gradient(135deg, #059669 0%, #047857 100%);
      transform: translateY(-1px);
      box-shadow: 0 4px 12px rgba(16, 185, 129, 0.35);
    }

    .btn:active { transform: translateY(0); }

    .btn-secondary {
      background: #1c2638;
      color: var(--text-bright);
      border: 1px solid var(--border);
      box-shadow: var(--shadow-sm);
    }

    .btn-secondary:hover {
      background: #233148;
      border-color: var(--border-hover);
      transform: translateY(-1px);
      box-shadow: var(--shadow-md);
    }

    .btn-sm { padding: 5px 10px; font-size: 11.5px; border-radius: var(--radius-sm); }

    .secret-list {
      max-height: 440px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 6px;
      padding-right: 2px;
    }

    .secret-list::-webkit-scrollbar { width: 6px; }
    .secret-list::-webkit-scrollbar-thumb { background: var(--border); border-radius: 4px; }

    .secret-item {
      background: #0d1320;
      border: 1px solid var(--border);
      padding: 10px 12px;
      border-radius: var(--radius-md);
      cursor: pointer;
      font-size: 12.5px;
      font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
      color: var(--text);
      word-break: break-all;
      transition: all 0.15s ease;
      border-left: 3px solid transparent;
    }

    .secret-item:hover {
      border-color: rgba(56, 189, 248, 0.4);
      background: #131d2e;
      color: var(--heading);
      transform: translateX(2px);
    }

    .secret-item.active {
      border-color: var(--accent);
      border-left: 3px solid var(--accent);
      background: #152238;
      color: var(--heading);
      font-weight: 600;
    }

    .key-row {
      display: grid;
      grid-template-columns: 190px 1fr 40px;
      gap: 10px;
      align-items: center;
      margin-bottom: 10px;
      background: #0d1320;
      padding: 8px 10px;
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
    }

    .key-name-badge {
      background: #172133;
      border: 1px solid var(--border);
      padding: 8px 10px;
      border-radius: var(--radius-sm);
      font-size: 12.5px;
      font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
      color: var(--accent);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .toggle-eye {
      background: #172133;
      border: 1px solid var(--border);
      color: var(--muted);
      cursor: pointer;
      font-size: 14px;
      width: 34px;
      height: 34px;
      border-radius: var(--radius-sm);
      display: flex;
      align-items: center;
      justify-content: center;
      transition: all 0.15s ease;
    }

    .toggle-eye:hover { color: var(--heading); border-color: var(--accent); background: #1e2c44; }

    .result-box {
      margin-top: 20px;
      background: #090e17;
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 16px;
      font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
      font-size: 12.5px;
    }

    .status-pill {
      padding: 4px 10px;
      border-radius: 20px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.04em;
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }

    .status-pill.COMPLETED {
      background: rgba(16, 185, 129, 0.15);
      color: #34d399;
      border: 1px solid rgba(16, 185, 129, 0.3);
    }

    .status-pill.FAILED {
      background: rgba(244, 63, 94, 0.15);
      color: #fb7185;
      border: 1px solid rgba(244, 63, 94, 0.3);
    }

    .tabs {
      display: flex;
      gap: 6px;
      margin-bottom: 20px;
      background: #0b111e;
      padding: 4px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border);
    }

    .tab {
      flex: 1;
      text-align: center;
      padding: 9px 14px;
      border-radius: var(--radius-sm);
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      color: var(--muted);
      transition: all 0.15s ease;
      border: 1px solid transparent;
    }

    .tab:hover { color: var(--text-bright); }

    .tab.active {
      background: #172133;
      border-color: var(--border);
      color: var(--heading);
      box-shadow: var(--shadow-sm);
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand-group">
        <div class="brand-icon">🔒</div>
        <div>
          <h1>SRE Secret Management Portal <span class="badge">Production Ready</span></h1>
          <p class="header-p">Direct connection via active Cloud & Kubernetes CLI authentication</p>
        </div>
      </div>
      <div class="auth-status">
        <span class="dot"></span> CLI Identity Active
      </div>
    </header>

    <div class="grid">
      <!-- Left Column: Cloud Provider & Secret Discovery -->
      <div class="card">
        <h2><span class="step-pill">1</span> Cloud Provider Discovery</h2>
        
        <label for="providerSelect">Provider</label>
        <select id="providerSelect" onchange="onProviderChange()">
          <option value="aws">AWS Secrets Manager</option>
          <option value="azure">Azure Key Vault</option>
        </select>

        <div id="awsConfig">
          <label for="awsRegion">AWS Region</label>
          <select id="awsRegion" onchange="onAwsRegionChange()">
            <optgroup label="US East & West (Most Popular)">
              <option value="us-west-2" selected>us-west-2 (US West - Oregon)</option>
              <option value="us-east-1">us-east-1 (US East - N. Virginia)</option>
              <option value="us-east-2">us-east-2 (US East - Ohio)</option>
              <option value="us-west-1">us-west-1 (US West - N. California)</option>
            </optgroup>
            <optgroup label="Europe">
              <option value="eu-west-1">eu-west-1 (Europe - Ireland)</option>
              <option value="eu-west-2">eu-west-2 (Europe - London)</option>
              <option value="eu-central-1">eu-central-1 (Europe - Frankfurt)</option>
              <option value="eu-north-1">eu-north-1 (Europe - Stockholm)</option>
              <option value="eu-west-3">eu-west-3 (Europe - Paris)</option>
              <option value="eu-south-1">eu-south-1 (Europe - Milan)</option>
            </optgroup>
            <optgroup label="Asia Pacific">
              <option value="ap-south-1">ap-south-1 (Asia Pacific - Mumbai)</option>
              <option value="ap-southeast-1">ap-southeast-1 (Asia Pacific - Singapore)</option>
              <option value="ap-southeast-2">ap-southeast-2 (Asia Pacific - Sydney)</option>
              <option value="ap-northeast-1">ap-northeast-1 (Asia Pacific - Tokyo)</option>
              <option value="ap-northeast-2">ap-northeast-2 (Asia Pacific - Seoul)</option>
              <option value="ap-south-2">ap-south-2 (Asia Pacific - Hyderabad)</option>
            </optgroup>
            <optgroup label="Americas & Other">
              <option value="ca-central-1">ca-central-1 (Canada - Central)</option>
              <option value="sa-east-1">sa-east-1 (South America - São Paulo)</option>
              <option value="me-central-1">me-central-1 (Middle East - UAE)</option>
              <option value="me-south-1">me-south-1 (Middle East - Bahrain)</option>
              <option value="af-south-1">af-south-1 (Africa - Cape Town)</option>
            </optgroup>
            <optgroup label="Custom">
              <option value="custom">✏️ Enter Custom Region...</option>
            </optgroup>
          </select>
          <input type="text" id="awsCustomRegion" placeholder="e.g. us-gov-west-1" style="display:none; margin-top: -6px;" />
        </div>

        <div id="azureConfig" style="display:none;">
          <!-- Step 2: Azure Resource Group Discovery -->
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
            <label for="azureResourceGroup" style="margin-bottom: 0;">2. Azure Resource Group</label>
            <button class="btn btn-secondary btn-sm" type="button" onclick="initAzureDiscovery(true)" title="Refresh Resource Groups">🔄 Refresh</button>
          </div>
          <input type="text" id="azureRgFilter" placeholder="🔍 Search Resource Groups..." oninput="filterResourceGroups()" style="margin-bottom: 6px; font-size: 12px; padding: 6px 10px;" />
          <select id="azureResourceGroup" onchange="onResourceGroupChange()" disabled style="margin-bottom: 4px;">
            <option value="">-- Select Provider first --</option>
          </select>
          <div id="azureRgStatus" style="font-size: 11px; color: var(--muted); margin-bottom: 12px;"></div>

          <!-- Step 3: Key Vault Discovery -->
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
            <label for="azureKeyVault" style="margin-bottom: 0;">3. Azure Key Vault</label>
            <button class="btn btn-secondary btn-sm" type="button" onclick="refreshKeyVaults()" title="Refresh Key Vaults">🔄 Refresh</button>
          </div>
          <input type="text" id="azureKvFilter" placeholder="🔍 Search Key Vaults..." oninput="filterKeyVaults()" style="margin-bottom: 6px; font-size: 12px; padding: 6px 10px;" />
          <select id="azureKeyVault" onchange="onKeyVaultChange()" disabled style="margin-bottom: 4px;">
            <option value="">-- Select Resource Group first --</option>
          </select>
          <div id="azureKvStatus" style="font-size: 11px; color: var(--muted); margin-bottom: 12px;"></div>

          <!-- Step 4: Key Vault Details & Access Validation -->
          <div id="azureVaultDetails" style="display:none; margin-bottom: 14px; background: #090e17; border: 1px solid var(--border); border-radius: var(--radius-md); padding: 12px;">
            <div style="font-size: 11px; color: var(--muted); text-transform: uppercase; font-weight: 700; margin-bottom: 4px;">Key Vault Target URL</div>
            <div id="azureVaultDisplay" style="font-family: ui-monospace, monospace; font-size: 12px; color: var(--accent); word-break: break-all;"></div>
            <div id="azureValidationStatus" style="margin-top: 6px; font-size: 12px;"></div>
          </div>
          <input type="hidden" id="azureVault" value="" />
        </div>

        <button class="btn btn-secondary btn-sm" style="width: 100%; margin-bottom: 14px; padding: 8px 12px;" onclick="loadSecretsList()">🔄 Discover Secrets</button>

        <label for="secretFilterInput">Filter by Secret Name</label>
        <input type="text" id="secretFilterInput" placeholder="🔍 Filter secret names..." oninput="filterSecretsList()" style="margin-bottom: 10px;" />

        <label for="keySearchInput">Find Secrets by Key Name</label>
        <div style="display: flex; gap: 6px; margin-bottom: 10px;">
          <input type="text" id="keySearchInput" placeholder="🔑 Key name(s), comma-separated (e.g. DB_HOST, DB_PORT)" style="margin-bottom: 0;" onkeydown="if(event.key==='Enter') searchSecretsByKey()" />
          <button class="btn btn-secondary btn-sm" type="button" onclick="searchSecretsByKey()" style="white-space: nowrap;">Find Key</button>
        </div>

        <label for="valueSearchInput">Find Secrets by Value</label>
        <div style="display: flex; gap: 6px; margin-bottom: 14px;">
          <input type="text" id="valueSearchInput" placeholder="💬 Value (e.g. redis-prod.internal)" style="margin-bottom: 0;" onkeydown="if(event.key==='Enter') searchSecretsByValue()" />
          <button class="btn btn-secondary btn-sm" type="button" onclick="searchSecretsByValue()" style="white-space: nowrap;">Find Value</button>
        </div>

        <label>Available Secrets (<span id="secretCount">0</span>)</label>
        <div class="secret-list" id="secretsList">
          <div style="font-size: 12.5px; color: var(--muted); text-align: center; padding: 24px;">Click <strong>Discover Secrets</strong> to list from cloud.</div>
        </div>
      </div>

      <!-- Right Column: Secret Inspection & Partial Key Update Form -->
      <div class="card">
        <div class="tabs">
          <div class="tab active" id="tabUpdate" onclick="switchTab('update')">✏️ Partial Key Update</div>
          <div class="tab" id="tabRollback" onclick="switchTab('rollback')">⏪ Version Rollback</div>
          <div class="tab" id="tabBulk" onclick="switchTab('bulk')">+ Add Key to All</div>
          <div class="tab" id="tabRefresh" onclick="switchTab('refresh')">🔄 New Version for All</div>
        </div>

        <!-- Update Form View -->
        <div id="viewUpdate">
          <div style="margin-bottom: 14px;">
            <label for="selectedSecret">Selected Secret</label>
            <input type="text" id="selectedSecret" placeholder="e.g. int-preprod-01-...-elasticache-secret" onchange="inspectSecret()" />
          </div>

          <div style="border-top: 1px solid var(--border); padding-top: 16px; margin-top: 16px;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
              <h2 style="margin: 0; font-size: 14px;"><span class="step-pill">2</span> Keys to Update (Unspecified keys are preserved)</h2>
              <button class="btn btn-secondary btn-sm" onclick="addNewKeyRow()">+ Add Key</button>
            </div>

            <div id="keysContainer">
              <div style="font-size: 12.5px; color: var(--muted); padding: 18px; text-align: center; border: 1px dashed var(--border); border-radius: var(--radius-md);">
                Select a secret from the left column to populate keys.
              </div>
            </div>

            <div style="display: flex; gap: 10px; margin-top: 20px;">
              <button class="btn btn-secondary" onclick="submitUpdate(true)">👁️ Preview / Dry-Run</button>
              <button class="btn" onclick="submitUpdate(false)">🚀 Apply Safe Cloud Update</button>
            </div>
          </div>
        </div>

        <!-- Rollback View -->
        <div id="viewRollback" style="display:none;">
          <div style="margin-bottom: 14px;">
            <label for="rollbackSecret">Secret ID</label>
            <div style="display: flex; gap: 8px;">
              <input type="text" id="rollbackSecret" placeholder="Secret to rollback" onchange="loadSecretVersions()" style="margin-bottom: 0;" />
              <button class="btn btn-secondary btn-sm" type="button" onclick="loadSecretVersions()" style="white-space: nowrap;">🔄 Fetch History</button>
            </div>
          </div>

          <div style="margin-bottom: 14px;">
            <label for="rollbackVersionSelect">Select Historical Version (Recent to Old)</label>
            <select id="rollbackVersionSelect" onchange="onVersionSelected()" style="margin-bottom: 6px;">
              <option value="">-- Select a secret to view version history --</option>
            </select>
            <div id="versionHistoryStatus" style="font-size: 12px; color: var(--muted); margin-bottom: 6px;"></div>
          </div>

          <div style="margin-bottom: 16px;">
            <label for="rollbackVersion">Historical Version ID to Restore</label>
            <input type="text" id="rollbackVersion" placeholder="Selected Version ID will appear here" />
          </div>

          <button class="btn btn-secondary" onclick="submitRollback()">⏪ Execute Version Rollback</button>
        </div>

        <!-- Bulk Add Key View -->
        <div id="viewBulk" style="display:none;">
          <div style="font-size: 12.5px; color: var(--muted); margin-bottom: 14px;">
            Adds the key/value below sequentially to <strong>every secret</strong> in the selected AWS region / Azure Key Vault. Secret list is randomly shuffled and processed one at a time. Secrets that already contain the key are skipped (never overwritten).
          </div>
          <label for="bulkKey">Key Name</label>
          <input type="text" id="bulkKey" placeholder="e.g. NEW_FEATURE_FLAG" />
          <label for="bulkValue">Value</label>
          <input type="password" id="bulkValue" placeholder="Value to add" autocomplete="new-password" />
          <label for="bulkPrefix">Secret Name Prefix (optional)</label>
          <input type="text" id="bulkPrefix" placeholder="Leave empty for all secrets" />
          <label for="bulkDelay">Delay Between Updates (seconds)</label>
          <input type="number" id="bulkDelay" value="10.0" min="0" step="0.5" placeholder="10.0" />
          <div style="display: flex; gap: 10px; margin-top: 14px;">
            <button class="btn btn-secondary" onclick="submitBulkAdd(true)">👁️ Preview / Dry-Run</button>
            <button class="btn" onclick="submitBulkAdd(false)">🚀 Add Key to All Secrets</button>
          </div>
        </div>

        <!-- Bulk Refresh View -->
        <div id="viewRefresh" style="display:none;">
          <div style="font-size: 12.5px; color: var(--muted); margin-bottom: 14px;">
            Creates a new version of <strong>every secret</strong> in the selected AWS region / Azure Key Vault with the <strong>same content</strong> (works for JSON objects, lists and plain text). Secrets are processed one at a time in random order.
          </div>
          <label for="refreshPrefix">Secret Name Prefix (optional)</label>
          <input type="text" id="refreshPrefix" placeholder="Leave empty for all secrets" />
          <label for="refreshDelay">Delay Between Updates (seconds)</label>
          <input type="number" id="refreshDelay" value="10.0" min="0" step="0.5" placeholder="10.0" />
          <div style="display: flex; gap: 10px; margin-top: 14px;">
            <button class="btn btn-secondary" onclick="submitBulkRefresh(true)">👁️ Preview / Dry-Run</button>
            <button class="btn" onclick="submitBulkRefresh(false)">🚀 Create New Version for All Secrets</button>
          </div>
        </div>

        <!-- Results / Output Box -->
        <div id="resultArea" style="display:none;" class="result-box">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; border-bottom: 1px solid var(--border); padding-bottom: 8px;">
            <div style="display: flex; align-items: center; gap: 8px;">
              <span style="font-size: 12px; font-weight: 700; color: var(--heading);">⚡ Operation Result</span>
            </div>
            <span id="resultPill" class="status-pill COMPLETED">COMPLETED</span>
          </div>
          <pre id="resultJson" style="white-space: pre-wrap; word-break: break-all; color: var(--text);"></pre>
        </div>
      </div>
    </div>
  </div>

  <script>
    let activeProvider = "aws";
    let activeKeys = [];
    let allDiscoveredSecrets = [];
    let discoveredResourceGroups = [];
    let discoveredKeyVaults = [];
    let isAzureValidated = false;
    let activeSearchFilter = null;
    let currentInspectedData = null;

    function getAwsRegion() {
      const sel = document.getElementById("awsRegion");
      if (!sel) return "us-west-2";
      if (sel.value === "custom") {
        const customInput = document.getElementById("awsCustomRegion");
        return (customInput && customInput.value.trim()) || "us-west-2";
      }
      return sel.value || "us-west-2";
    }

    function onAwsRegionChange() {
      const sel = document.getElementById("awsRegion");
      const customInput = document.getElementById("awsCustomRegion");
      if (sel.value === "custom") {
        customInput.style.display = "block";
        customInput.focus();
      } else {
        customInput.style.display = "none";
      }
    }

    function onProviderChange() {
      activeProvider = document.getElementById("providerSelect").value;
      document.getElementById("awsConfig").style.display = activeProvider === "aws" ? "block" : "none";
      document.getElementById("azureConfig").style.display = activeProvider === "azure" ? "block" : "none";

      if (activeProvider === "azure" && discoveredResourceGroups.length === 0) {
        initAzureDiscovery();
      }
    }

    async function initAzureDiscovery(forceRefresh = false) {
      const rgSelect = document.getElementById("azureResourceGroup");
      const kvSelect = document.getElementById("azureKeyVault");
      const rgStatus = document.getElementById("azureRgStatus");
      const kvStatus = document.getElementById("azureKvStatus");
      const vaultDetails = document.getElementById("azureVaultDetails");

      rgSelect.disabled = true;
      rgSelect.innerHTML = '<option value="">⏳ Discovering accessible Resource Groups...</option>';
      kvSelect.disabled = true;
      kvSelect.innerHTML = '<option value="">-- Select Resource Group first --</option>';
      rgStatus.innerText = "Authenticating with Azure CLI & discovering Resource Groups...";
      kvStatus.innerText = "";
      vaultDetails.style.display = "none";
      document.getElementById("azureVault").value = "";
      isAzureValidated = false;

      try {
        const url = `/api/azure/resource-groups${forceRefresh ? "?refresh=true" : ""}&_ts=${Date.now()}`;
        const resp = await fetch(url, { cache: "no-store" });
        if (!resp.ok) {
          const errData = await resp.json().catch(() => ({ detail: resp.statusText }));
          throw new Error(errData.detail || resp.statusText);
        }
        discoveredResourceGroups = await resp.json();

        if (discoveredResourceGroups.length === 0) {
          rgSelect.innerHTML = '<option value="">⚠️ No Resource Groups found</option>';
          rgStatus.innerText = "No accessible Resource Groups found in active Azure subscription.";
          return;
        }

        renderResourceGroupOptions(discoveredResourceGroups);
        rgSelect.disabled = false;
        rgStatus.innerText = `Discovered ${discoveredResourceGroups.length} accessible Resource Group(s).`;
      } catch (err) {
        rgSelect.innerHTML = '<option value="">⚠️ Discovery failed</option>';
        rgStatus.innerHTML = `<span style="color:var(--danger);">Error: ${escapeAttr(err.message)}</span>`;
      }
    }

    function renderResourceGroupOptions(groups) {
      const rgSelect = document.getElementById("azureResourceGroup");
      rgSelect.innerHTML = "";
      
      const defaultOpt = document.createElement("option");
      defaultOpt.value = "";
      defaultOpt.innerText = `-- Select a Resource Group (${groups.length} available) --`;
      rgSelect.appendChild(defaultOpt);

      groups.forEach(rg => {
        const opt = document.createElement("option");
        opt.value = rg.name;
        opt.dataset.sub = rg.subscription_id || "";
        opt.innerText = `${rg.name}${rg.location ? ' (' + rg.location + ')' : ''}`;
        rgSelect.appendChild(opt);
      });
    }

    function filterResourceGroups() {
      const query = document.getElementById("azureRgFilter").value.trim().toLowerCase();
      if (!query) {
        renderResourceGroupOptions(discoveredResourceGroups);
        return;
      }
      const filtered = discoveredResourceGroups.filter(rg =>
        rg.name.toLowerCase().includes(query) || (rg.location && rg.location.toLowerCase().includes(query))
      );
      renderResourceGroupOptions(filtered);
    }

    async function onResourceGroupChange(forceRefresh = false) {
      const rgSelect = document.getElementById("azureResourceGroup");
      const kvSelect = document.getElementById("azureKeyVault");
      const kvStatus = document.getElementById("azureKvStatus");
      const vaultDetails = document.getElementById("azureVaultDetails");
      const selectedRg = rgSelect.value;

      vaultDetails.style.display = "none";
      document.getElementById("azureVault").value = "";
      isAzureValidated = false;

      if (!selectedRg) {
        kvSelect.disabled = true;
        kvSelect.innerHTML = '<option value="">-- Select Resource Group first --</option>';
        kvStatus.innerText = "";
        return;
      }

      kvSelect.disabled = true;
      kvSelect.innerHTML = `<option value="">⏳ Loading Key Vaults in ${escapeAttr(selectedRg)}...</option>`;
      kvStatus.innerText = `Fetching Key Vaults in Resource Group "${selectedRg}"...`;

      try {
        const selectedOpt = rgSelect.selectedOptions[0];
        const subId = selectedOpt ? selectedOpt.dataset.sub : "";
        const url = `/api/azure/key-vaults?resource_group=${encodeURIComponent(selectedRg)}${subId ? '&subscription_id=' + encodeURIComponent(subId) : ''}${forceRefresh ? '&refresh=true' : ''}&_ts=${Date.now()}`;
        const resp = await fetch(url, { cache: "no-store" });
        if (!resp.ok) {
          const errData = await resp.json().catch(() => ({ detail: resp.statusText }));
          throw new Error(errData.detail || resp.statusText);
        }
        discoveredKeyVaults = await resp.json();

        if (discoveredKeyVaults.length === 0) {
          kvSelect.innerHTML = `<option value="">⚠️ No Key Vaults in ${escapeAttr(selectedRg)}</option>`;
          kvStatus.innerHTML = `<span style="color:var(--warning);">No Key Vaults found in Resource Group "${escapeAttr(selectedRg)}".</span>`;
          return;
        }

        renderKeyVaultOptions(discoveredKeyVaults);
        kvSelect.disabled = false;
        kvStatus.innerText = `Discovered ${discoveredKeyVaults.length} Key Vault(s) in "${selectedRg}".`;
      } catch (err) {
        kvSelect.innerHTML = '<option value="">⚠️ Failed to load Key Vaults</option>';
        kvStatus.innerHTML = `<span style="color:var(--danger);">Error: ${escapeAttr(err.message)}</span>`;
      }
    }

    function refreshKeyVaults() {
      const rgSelect = document.getElementById("azureResourceGroup");
      if (rgSelect.value) {
        onResourceGroupChange(true);
      } else {
        alert("Please select a Resource Group first.");
      }
    }

    function renderKeyVaultOptions(vaults) {
      const kvSelect = document.getElementById("azureKeyVault");
      kvSelect.innerHTML = "";

      const defaultOpt = document.createElement("option");
      defaultOpt.value = "";
      defaultOpt.innerText = `-- Select a Key Vault (${vaults.length} available) --`;
      kvSelect.appendChild(defaultOpt);

      vaults.forEach(v => {
        const opt = document.createElement("option");
        opt.value = v.vault_url;
        opt.dataset.name = v.name;
        opt.innerText = `${v.name} — ${v.vault_url}`;
        kvSelect.appendChild(opt);
      });
    }

    function filterKeyVaults() {
      const query = document.getElementById("azureKvFilter").value.trim().toLowerCase();
      if (!query) {
        renderKeyVaultOptions(discoveredKeyVaults);
        return;
      }
      const filtered = discoveredKeyVaults.filter(v =>
        v.name.toLowerCase().includes(query) || v.vault_url.toLowerCase().includes(query)
      );
      renderKeyVaultOptions(filtered);
    }

    async function onKeyVaultChange() {
      const kvSelect = document.getElementById("azureKeyVault");
      const vaultUrl = kvSelect.value;
      const vaultDetails = document.getElementById("azureVaultDetails");
      const vaultDisplay = document.getElementById("azureVaultDisplay");
      const validationStatus = document.getElementById("azureValidationStatus");
      const azureVaultInput = document.getElementById("azureVault");

      if (!vaultUrl) {
        vaultDetails.style.display = "none";
        azureVaultInput.value = "";
        isAzureValidated = false;
        return;
      }

      azureVaultInput.value = vaultUrl;
      vaultDisplay.innerText = vaultUrl;
      validationStatus.innerHTML = '<span style="color:var(--accent);">⏳ Validating Azure identity & Key Vault permissions...</span>';
      vaultDetails.style.display = "block";
      isAzureValidated = false;

      try {
        const resp = await fetch("/api/azure/validate-vault", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ vault_url: vaultUrl })
        });
        if (!resp.ok) {
          const errData = await resp.json().catch(() => ({ detail: resp.statusText }));
          throw new Error(errData.detail || resp.statusText);
        }
        const data = await resp.json();
        isAzureValidated = true;
        validationStatus.innerHTML = '<span style="color:#3fb950;font-weight:600;">✅ Permissions Validated: Read & List verified</span>';
      } catch (err) {
        isAzureValidated = false;
        validationStatus.innerHTML = `<span style="color:var(--danger);font-weight:600;">❌ Validation Failed: ${escapeAttr(err.message)}</span>`;
      }
    }

    function switchTab(tab) {
      document.getElementById("tabUpdate").className = "tab " + (tab === "update" ? "active" : "");
      document.getElementById("tabRollback").className = "tab " + (tab === "rollback" ? "active" : "");
      document.getElementById("tabBulk").className = "tab " + (tab === "bulk" ? "active" : "");
      document.getElementById("tabRefresh").className = "tab " + (tab === "refresh" ? "active" : "");
      document.getElementById("viewRefresh").style.display = tab === "refresh" ? "block" : "none";
      document.getElementById("viewUpdate").style.display = tab === "update" ? "block" : "none";
      document.getElementById("viewRollback").style.display = tab === "rollback" ? "block" : "none";
      document.getElementById("viewBulk").style.display = tab === "bulk" ? "block" : "none";
      if (tab === "rollback") {
        const secId = document.getElementById("selectedSecret").value.trim();
        if (secId) {
          document.getElementById("rollbackSecret").value = secId;
          loadSecretVersions();
        }
      }
    }

    async function loadSecretsList() {
      if (activeProvider === "azure" && !isAzureValidated) {
        alert("Please select a Resource Group and Key Vault, and ensure permission validation succeeds before discovering secrets.");
        return;
      }

      const listEl = document.getElementById("secretsList");
      listEl.innerHTML = '<div style="color:var(--muted);text-align:center;padding:10px;">Discovering cloud secrets...</div>';
      
      const region = getAwsRegion();
      const vaultUrl = document.getElementById("azureVault").value;
      const url = `/api/secrets?provider=${activeProvider}&region=${encodeURIComponent(region)}&vault_url=${encodeURIComponent(vaultUrl)}&_ts=${Date.now()}`;

      try {
        const resp = await fetch(url, { cache: "no-store" });
        if (!resp.ok) throw new Error(await resp.text());
        const secrets = await resp.json();
        
        allDiscoveredSecrets = secrets;
        activeSearchFilter = null;
        document.getElementById("secretFilterInput").value = "";
        renderSecretsList(allDiscoveredSecrets);
      } catch (err) {
        listEl.innerHTML = `<div style="color:var(--danger);font-size:12px;padding:8px;">Error: ${err.message}</div>`;
      }
    }

    function renderSecretsList(secrets) {
      const listEl = document.getElementById("secretsList");
      document.getElementById("secretCount").innerText = allDiscoveredSecrets.length === secrets.length
        ? secrets.length
        : `${secrets.length} of ${allDiscoveredSecrets.length}`;

      if (secrets.length === 0) {
        listEl.innerHTML = '<div style="color:var(--muted);text-align:center;padding:10px;">No matching secrets found.</div>';
        return;
      }

      listEl.innerHTML = "";
      const selectedId = document.getElementById("selectedSecret").value.trim();
      secrets.forEach(s => {
        const item = document.createElement("div");
        item.className = "secret-item" + (s.secret_id === selectedId ? " active" : "");
        item.innerText = s.secret_id;
        item.onclick = () => selectSecret(s.secret_id);
        listEl.appendChild(item);
      });
    }

    function filterSecretsList() {
      const query = document.getElementById("secretFilterInput").value.trim().toLowerCase();
      if (!query) {
        renderSecretsList(allDiscoveredSecrets);
        return;
      }
      const filtered = allDiscoveredSecrets.filter(s => s.secret_id.toLowerCase().includes(query));
      renderSecretsList(filtered);
    }

    async function searchSecretsByKey() {
      if (activeProvider === "azure" && !isAzureValidated) {
        alert("Please select a Resource Group and Key Vault, and ensure permission validation succeeds before searching secrets.");
        return;
      }

      const keyName = document.getElementById("keySearchInput").value.trim();
      if (!keyName) {
        alert("Please enter a key name to search.");
        return;
      }

      activeSearchFilter = { type: "key", term: keyName };

      const listEl = document.getElementById("secretsList");
      listEl.innerHTML = `<div style="color:var(--muted);text-align:center;padding:10px;">Scanning cloud secrets for key "${escapeAttr(keyName)}"...</div>`;

      const region = getAwsRegion();
      const vaultUrl = document.getElementById("azureVault").value;
      const url = `/api/secrets/search-by-key?provider=${activeProvider}&key_name=${encodeURIComponent(keyName)}&region=${encodeURIComponent(region)}&vault_url=${encodeURIComponent(vaultUrl)}&_ts=${Date.now()}`;

      try {
        const resp = await fetch(url, { cache: "no-store" });
        if (!resp.ok) throw new Error(await resp.text());
        const matchingIds = await resp.json();

        document.getElementById("secretCount").innerText = `${matchingIds.length} containing key "${keyName}"`;

        if (matchingIds.length === 0) {
          listEl.innerHTML = `<div style="color:var(--warning);text-align:center;padding:10px;">No secrets found containing key "${escapeAttr(keyName)}".</div>`;
          return;
        }

        listEl.innerHTML = "";
        const selectedId = document.getElementById("selectedSecret").value.trim();
        matchingIds.forEach(id => {
          const item = document.createElement("div");
          item.className = "secret-item" + (id === selectedId ? " active" : "");
          item.innerHTML = `<div style="font-weight:600;color:var(--heading);">${escapeAttr(id)}</div><div style="font-size:11px;color:var(--accent);margin-top:2px;">contains key: ${escapeAttr(keyName)}</div>`;
          item.onclick = () => selectSecret(id);
          listEl.appendChild(item);
        });
      } catch (err) {
        listEl.innerHTML = `<div style="color:var(--danger);font-size:12px;padding:8px;">Search error: ${err.message}</div>`;
      }
    }

    async function searchSecretsByValue() {
      if (activeProvider === "azure" && !isAzureValidated) {
        alert("Please select a Resource Group and Key Vault, and ensure permission validation succeeds before searching secrets.");
        return;
      }

      const valueText = document.getElementById("valueSearchInput").value.trim();
      if (!valueText) {
        alert("Please enter a value to search.");
        return;
      }

      activeSearchFilter = { type: "value", term: valueText };

      const listEl = document.getElementById("secretsList");
      listEl.innerHTML = `<div style="color:var(--muted);text-align:center;padding:10px;">Scanning cloud secrets for value...</div>`;

      const region = getAwsRegion();
      const vaultUrl = document.getElementById("azureVault").value;
      const url = `/api/secrets/search-by-value?provider=${activeProvider}&value=${encodeURIComponent(valueText)}&region=${encodeURIComponent(region)}&vault_url=${encodeURIComponent(vaultUrl)}&_ts=${Date.now()}`;

      try {
        const resp = await fetch(url, { cache: "no-store" });
        if (!resp.ok) throw new Error(await resp.text());
        const matchingIds = await resp.json();

        document.getElementById("secretCount").innerText = `${matchingIds.length} containing matching value`;

        if (matchingIds.length === 0) {
          listEl.innerHTML = `<div style="color:var(--warning);text-align:center;padding:10px;">No secrets found containing matching value.</div>`;
          return;
        }

        listEl.innerHTML = "";
        const selectedId = document.getElementById("selectedSecret").value.trim();
        matchingIds.forEach(id => {
          const item = document.createElement("div");
          item.className = "secret-item" + (id === selectedId ? " active" : "");
          item.innerHTML = `<div style="font-weight:600;color:var(--heading);">${escapeAttr(id)}</div><div style="font-size:11px;color:var(--accent);margin-top:2px;">contains matching value</div>`;
          item.onclick = () => selectSecret(id);
          listEl.appendChild(item);
        });
      } catch (err) {
        listEl.innerHTML = `<div style="color:var(--danger);font-size:12px;padding:8px;">Search error: ${err.message}</div>`;
      }
    }

    function selectSecret(id) {
      document.getElementById("selectedSecret").value = id;
      document.getElementById("rollbackSecret").value = id;
      document.querySelectorAll(".secret-item").forEach(el => el.classList.toggle("active", el.innerText === id));
      inspectSecret();
      if (document.getElementById("viewRollback").style.display !== "none") {
        loadSecretVersions();
      }
    }

    async function loadSecretVersions() {
      const secretId = document.getElementById("rollbackSecret").value.trim();
      const selectEl = document.getElementById("rollbackVersionSelect");
      const statusEl = document.getElementById("versionHistoryStatus");
      const versionInput = document.getElementById("rollbackVersion");

      if (!secretId) {
        selectEl.innerHTML = '<option value="">-- Enter secret ID and fetch history --</option>';
        statusEl.innerText = "";
        return;
      }

      selectEl.innerHTML = '<option value="">Loading historical versions...</option>';
      statusEl.innerText = "Querying version history from cloud provider...";

      const region = getAwsRegion();
      const vaultUrl = document.getElementById("azureVault").value;
      const url = `/api/secret/versions?provider=${activeProvider}&secret_id=${encodeURIComponent(secretId)}&region=${encodeURIComponent(region)}&vault_url=${encodeURIComponent(vaultUrl)}&_ts=${Date.now()}`;

      try {
        const resp = await fetch(url, { cache: "no-store" });
        if (!resp.ok) throw new Error(await resp.text());
        const versions = await resp.json();

        selectEl.innerHTML = "";
        if (!versions || versions.length === 0) {
          selectEl.innerHTML = '<option value="">No version history found</option>';
          statusEl.innerText = "No versions returned for this secret.";
          return;
        }

        const defaultOpt = document.createElement("option");
        defaultOpt.value = "";
        defaultOpt.innerText = `-- Select from ${versions.length} versions (Recent to Old) --`;
        selectEl.appendChild(defaultOpt);

        versions.forEach((v, idx) => {
          const opt = document.createElement("option");
          opt.value = v.version_id;
          const dt = v.created_date ? new Date(v.created_date).toISOString().replace("T", " ").substring(0, 19) + " UTC" : "Date unknown";
          const tag = v.is_current ? " [CURRENT ACTIVE]" : (v.staging_labels && v.staging_labels.length > 0 ? ` [${v.staging_labels.join(",")}]` : ` [v${versions.length - idx}]`);
          opt.innerText = `${dt} — ${v.version_id}${tag}`;
          selectEl.appendChild(opt);
        });

        statusEl.innerText = `Found ${versions.length} historical versions sorted newest to oldest.`;

        if (versions.length > 1) {
          selectEl.selectedIndex = 2;
          onVersionSelected();
        } else if (versions.length === 1) {
          selectEl.selectedIndex = 1;
          onVersionSelected();
        }
      } catch (err) {
        selectEl.innerHTML = '<option value="">Failed to load versions</option>';
        statusEl.innerText = "Error: " + err.message;
      }
    }

    function onVersionSelected() {
      const selectEl = document.getElementById("rollbackVersionSelect");
      const versionInput = document.getElementById("rollbackVersion");
      if (selectEl && selectEl.value) {
        versionInput.value = selectEl.value;
      }
    }

    function renderInspectedKeys(filter) {
      const container = document.getElementById("keysContainer");
      container.innerHTML = "";
      if (!currentInspectedData) return;

      const allKeys = currentInspectedData.existing_keys || [];
      const existingValues = currentInspectedData.values || {};

      if (allKeys.length === 0) {
        container.innerHTML = '<div style="font-size:13px;color:var(--warning);padding:8px;">Secret is empty or new. Click "+ Add Key" to define initial keys.</div>';
        return;
      }

      let keysToRender = allKeys;
      let filterBanner = "";

      if (filter && filter.term) {
        const term = filter.term.toLowerCase();
        if (filter.type === "key") {
          const terms = term.split(",").map(t => t.trim()).filter(Boolean);
          keysToRender = allKeys.filter(k => terms.some(t => k.toLowerCase().includes(t)));
        } else if (filter.type === "value") {
          keysToRender = allKeys.filter(k => {
            const v = existingValues[k];
            return v !== undefined && String(v).toLowerCase().includes(term);
          });
        }

        if (keysToRender.length < allKeys.length) {
          filterBanner = `
            <div style="display:flex;justify-content:space-between;align-items:center;background:var(--surface);padding:8px 12px;border:1px solid var(--border);border-radius:var(--radius-sm);margin-bottom:12px;font-size:12px;">
              <span>🔍 Filtered by ${filter.type}: <strong style="color:var(--accent);">${escapeAttr(filter.term)}</strong> (${keysToRender.length} of ${allKeys.length} keys shown)</span>
              <button class="btn btn-secondary btn-sm" style="padding:2px 8px;font-size:11px;" type="button" onclick="showAllKeys()">Show All (${allKeys.length})</button>
            </div>
          `;
        }
      }

      if (filterBanner) {
        const bannerEl = document.createElement("div");
        bannerEl.innerHTML = filterBanner;
        container.appendChild(bannerEl);
      }

      if (keysToRender.length === 0) {
        const noMatchMsg = document.createElement("div");
        noMatchMsg.innerHTML = `
          <div style="font-size:12.5px;color:var(--warning);padding:12px;text-align:center;">
            No keys in this secret match ${filter ? filter.type : "filter"} "${escapeAttr(filter ? filter.term : "")}".
            <div style="margin-top:8px;">
              <button class="btn btn-secondary btn-sm" type="button" onclick="showAllKeys()">Show All Keys (${allKeys.length})</button>
            </div>
          </div>
        `;
        container.appendChild(noMatchMsg);
      } else {
        keysToRender.forEach(k => addKeyRow(k, existingValues[k] !== undefined ? existingValues[k] : "", true));
      }
    }

    function showAllKeys() {
      activeSearchFilter = null;
      renderInspectedKeys(null);
    }

    async function inspectSecret() {
      const secretId = document.getElementById("selectedSecret").value.trim();
      if (!secretId) return;

      const region = getAwsRegion();
      const vaultUrl = document.getElementById("azureVault").value;
      const container = document.getElementById("keysContainer");
      container.innerHTML = '<div style="color:var(--muted);padding:10px;">Loading secret keys from cloud...</div>';

      try {
        const url = `/api/secret/inspect?provider=${activeProvider}&secret_id=${encodeURIComponent(secretId)}&region=${encodeURIComponent(region)}&vault_url=${encodeURIComponent(vaultUrl)}&_ts=${Date.now()}`;
        const resp = await fetch(url, { cache: "no-store" });
        if (!resp.ok) throw new Error(await resp.text());
        const data = await resp.json();

        currentInspectedData = data;
        activeKeys = data.existing_keys || [];
        if (data.raw_document !== null && data.raw_document !== undefined) {
          container.innerHTML = `
            <div style="font-size:12.5px;color:var(--warning);padding:8px;">
              This secret is a JSON ${Array.isArray(data.raw_document) ? "list" : "value"}, not a key-value object, so keys cannot be edited here (read-only).
            </div>
            <pre style="white-space:pre-wrap;word-break:break-all;font-size:12px;padding:8px;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-sm);max-height:300px;overflow:auto;">${escapeAttr(JSON.stringify(data.raw_document, null, 2))}</pre>`;
          return;
        }
        renderInspectedKeys(activeSearchFilter);
      } catch (err) {
        container.innerHTML = `<div style="color:var(--danger);font-size:13px;padding:8px;">Failed to inspect: ${err.message}</div>`;
      }
    }

    function escapeAttr(str) {
      if (str === null || str === undefined) return "";
      return String(str)
        .replace(/&/g, '&amp;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
    }

    function addKeyRow(keyName = "", val = "", isExisting = false) {
      const container = document.getElementById("keysContainer");
      if (container.innerText.includes("Select a secret") || container.innerText.includes("Loading")) {
        container.innerHTML = "";
      }

      const row = document.createElement("div");
      row.className = "key-row";

      if (isExisting) {
        row.innerHTML = `
          <div class="key-name-badge">${keyName}</div>
          <input type="password" class="key-val-input" data-key="${keyName}" data-original="${escapeAttr(val)}" value="${escapeAttr(val)}" placeholder="Secret value" oninput="checkKeyModified(this)" />
          <button class="toggle-eye" type="button" title="Toggle Show/Hide" onclick="toggleMask(this)">👁️</button>
        `;
      } else {
        row.innerHTML = `
          <input type="text" class="custom-key-input" placeholder="KEY_NAME" style="margin-bottom:0;" />
          <input type="password" class="key-val-input" data-original="" value="${escapeAttr(val)}" placeholder="Secret value" style="margin-bottom:0;" oninput="checkKeyModified(this)" />
          <button class="toggle-eye" type="button" title="Toggle Show/Hide" onclick="toggleMask(this)">👁️</button>
        `;
      }
      container.appendChild(row);
    }

    function addNewKeyRow() {
      addKeyRow("", "", false);
    }

    function toggleMask(btn) {
      const input = btn.previousElementSibling;
      input.type = input.type === "password" ? "text" : "password";
    }

    function checkKeyModified(input) {
      const original = input.dataset.original !== undefined ? input.dataset.original : "";
      const isCustom = input.parentElement.querySelector(".custom-key-input") !== null;
      const isChanged = isCustom ? Boolean(input.value) : input.value !== original;
      input.style.borderColor = isChanged ? "var(--warning)" : "var(--border)";
    }

    function collectUpdates() {
      const updates = {};
      const rows = document.querySelectorAll(".key-row");
      rows.forEach(r => {
        const badge = r.querySelector(".key-name-badge");
        const customKey = r.querySelector(".custom-key-input");
        const valInput = r.querySelector(".key-val-input");
        const val = valInput ? valInput.value : "";
        const original = valInput && valInput.dataset.original !== undefined ? valInput.dataset.original : "";

        if (badge) {
          const key = badge.innerText.trim();
          if (key && val !== original) {
            updates[key] = val;
          }
        } else if (customKey) {
          const key = customKey.value.trim();
          if (key && val) {
            updates[key] = val;
          }
        }
      });
      return updates;
    }

    async function submitUpdate(dryRun) {
      if (activeProvider === "azure" && !document.getElementById("azureVault").value) {
        alert("Please select and validate an Azure Key Vault first.");
        return;
      }

      const secretId = document.getElementById("selectedSecret").value.trim();
      const updates = collectUpdates();

      if (!secretId) {
        alert("Please select or enter a secret identifier.");
        return;
      }
      if (Object.keys(updates).length === 0) {
        alert("Please enter a new value for at least one key.");
        return;
      }

      if (!dryRun) {
        const keyList = Object.keys(updates).join(", ");
        const confirmed = confirm(
          `CONFIRMATION REQUIRED:\n\nAre you sure you want to update secret:\n"${secretId}"\n\nUpdated keys:\n${keyList}\n\nProvider: ${activeProvider.toUpperCase()}`
        );
        if (!confirmed) return;
      }

      const body = {
        provider: activeProvider,
        secret_id: secretId,
        updates: updates,
        region: getAwsRegion(),
        vault_url: document.getElementById("azureVault").value,
        environment: "prod",
        dry_run: dryRun,
        skip_restart: false
      };

      const resultArea = document.getElementById("resultArea");
      const resultJson = document.getElementById("resultJson");
      const resultPill = document.getElementById("resultPill");

      resultArea.style.display = "block";
      resultJson.innerText = dryRun ? "Computing dry-run preview..." : "Applying safe merge and cloud write...";

      try {
        const endpoint = dryRun ? "/api/secret/preview" : "/api/secret/update";
        const resp = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body)
        });
        const res = await resp.json();
        
        resultPill.className = "status-pill " + (res.state || "COMPLETED");
        resultPill.innerText = res.state || "COMPLETED";
        resultJson.innerText = JSON.stringify(res, null, 2);
      } catch (err) {
        resultPill.className = "status-pill FAILED";
        resultPill.innerText = "ERROR";
        resultJson.innerText = err.message;
      }
    }

    async function submitBulkAdd(dryRun) {
      if (activeProvider === "azure" && !document.getElementById("azureVault").value) {
        alert("Please select and validate an Azure Key Vault first.");
        return;
      }

      const key = document.getElementById("bulkKey").value.trim();
      const value = document.getElementById("bulkValue").value;
      if (!key || !value) {
        alert("Both key name and value are required.");
        return;
      }

      const scope = activeProvider === "azure" ? document.getElementById("azureVault").value : getAwsRegion();
      if (!dryRun && !confirm(
        `CONFIRMATION REQUIRED:\n\nAdd key "${key}" to ALL secrets in:\n${activeProvider.toUpperCase()} (${scope})?\n\nSecrets already containing this key are skipped.`
      )) return;

      const body = {
        provider: activeProvider,
        key: key,
        value: value,
        region: getAwsRegion(),
        vault_url: document.getElementById("azureVault").value,
        prefix: document.getElementById("bulkPrefix").value.trim() || null,
        environment: "prod",
        dry_run: dryRun,
        delay_seconds: document.getElementById("bulkDelay") ? (parseFloat(document.getElementById("bulkDelay").value) || 10.0) : 10.0,
        max_secrets: document.getElementById("bulkMax") ? (parseInt(document.getElementById("bulkMax").value) || null) : null
      };

      const resultArea = document.getElementById("resultArea");
      const resultJson = document.getElementById("resultJson");
      const resultPill = document.getElementById("resultPill");

      resultArea.style.display = "block";
      resultJson.innerText = dryRun ? "Scanning secrets for dry-run preview..." : "Adding key to all secrets...";

      try {
        const resp = await fetch("/api/secrets/bulk-add-key", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body)
        });
        const res = await resp.json();
        if (!resp.ok) throw new Error(res.detail || resp.statusText);
        resultPill.className = "status-pill " + (res.failed ? "FAILED" : "COMPLETED");
        resultPill.innerText = `${res.added} ${dryRun ? "would add" : "added"} / ${res.skipped} skipped / ${res.deferred} deferred / ${res.failed} failed`;
        resultJson.innerText = JSON.stringify(res, null, 2);
      } catch (err) {
        resultPill.className = "status-pill FAILED";
        resultPill.innerText = "ERROR";
        resultJson.innerText = err.message;
      }
    }

    async function submitBulkRefresh(dryRun) {
      if (activeProvider === "azure" && !document.getElementById("azureVault").value) {
        alert("Please select and validate an Azure Key Vault first.");
        return;
      }

      const scope = activeProvider === "azure" ? document.getElementById("azureVault").value : getAwsRegion();
      if (!dryRun && !confirm(
        `CONFIRMATION REQUIRED:\n\nCreate a new version (same content) of ALL secrets in:\n${activeProvider.toUpperCase()} (${scope})?`
      )) return;

      const body = {
        provider: activeProvider,
        region: getAwsRegion(),
        vault_url: document.getElementById("azureVault").value,
        prefix: document.getElementById("refreshPrefix").value.trim() || null,
        environment: "prod",
        dry_run: dryRun,
        delay_seconds: parseFloat(document.getElementById("refreshDelay").value) || 0
      };

      const resultArea = document.getElementById("resultArea");
      const resultJson = document.getElementById("resultJson");
      const resultPill = document.getElementById("resultPill");

      resultArea.style.display = "block";
      resultJson.innerText = dryRun ? "Scanning secrets for dry-run preview..." : "Creating new versions for all secrets...";

      try {
        const resp = await fetch("/api/secrets/bulk-refresh", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body)
        });
        const res = await resp.json();
        if (!resp.ok) throw new Error(res.detail || resp.statusText);
        resultPill.className = "status-pill " + (res.failed ? "FAILED" : "COMPLETED");
        resultPill.innerText = `${res.added} ${dryRun ? "would refresh" : "refreshed"} / ${res.deferred} deferred / ${res.failed} failed`;
        resultJson.innerText = JSON.stringify(res, null, 2);
      } catch (err) {
        resultPill.className = "status-pill FAILED";
        resultPill.innerText = "ERROR";
        resultJson.innerText = err.message;
      }
    }

    async function submitRollback() {
      if (activeProvider === "azure" && !document.getElementById("azureVault").value) {
        alert("Please select and validate an Azure Key Vault first.");
        return;
      }

      const secretId = document.getElementById("rollbackSecret").value.trim();
      const versionId = document.getElementById("rollbackVersion").value.trim();
      if (!secretId || !versionId) {
        alert("Secret ID and Version ID are both required.");
        return;
      }

      const confirmed = confirm(
        `CONFIRMATION REQUIRED:\n\nAre you sure you want to ROLL BACK secret:\n"${secretId}"\n\nto version:\n"${versionId}"\n\nProvider: ${activeProvider.toUpperCase()}`
      );
      if (!confirmed) return;

      const body = {
        provider: activeProvider,
        secret_id: secretId,
        target_version_id: versionId,
        region: getAwsRegion(),
        vault_url: document.getElementById("azureVault").value,
        environment: "prod"
      };

      const resultArea = document.getElementById("resultArea");
      const resultJson = document.getElementById("resultJson");
      const resultPill = document.getElementById("resultPill");

      resultArea.style.display = "block";
      resultJson.innerText = "Restoring historical version as new cloud secret version...";

      try {
        const resp = await fetch("/api/secret/rollback", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body)
        });
        const res = await resp.json();
        resultPill.className = "status-pill " + (res.state || "COMPLETED");
        resultPill.innerText = res.state || "COMPLETED";
        resultJson.innerText = JSON.stringify(res, null, 2);
      } catch (err) {
        resultPill.className = "status-pill FAILED";
        resultPill.innerText = "ERROR";
        resultJson.innerText = err.message;
      }
    }
  </script>
</body>
</html>
"""
