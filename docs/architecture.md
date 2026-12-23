# Architecture Guide

`sre-secret-manager` is an internal SRE platform designed to safely create, preview, and partially update multi-key JSON secrets stored in cloud secret providers (AWS Secrets Manager and Azure Key Vault), orchestrate automated synchronization into Kubernetes clusters through External Secrets Operator (ESO), and verify zero-downtime rolling pod restarts via Stakater Reloader.

---

## 1. Multi-Phase Lifecycle Architecture

The platform operates across three integrated phases:

```
[ Phase 1: Automation Engine ]  ──>  [ Phase 2: ESO Synchronization ]  ──>  [ Phase 3: Reloader Workload Restart ]
- Cloud Discovery & Key/Value Search - Patch force-sync on ExternalSecret    - Reloader detects SHA256 digest change
- Safe Shallow JSON Merge            - ESO polls Cloud Provider              - Rolling restart of Deployment/StatefulSet
- Dry-Run Diff Preview               - Reconciles native K8s Secret          - Readiness check & rollout verification
- Versioned Cloud Write
```

```mermaid
graph TD
    A[SRE Operator / Automation] -->|Phase 1: Safe Partial Update| B[sre-secret CLI / Portal UI]
    B --> C[Policy & Validation Engine]
    C --> D[Secret Workflow Engine]
    D --> E[Provider Adapters]
    E -->|boto3| F[AWS Secrets Manager]
    E -->|azure-keyvault-secrets| G[Azure Key Vault]
    D --> H[Safe Shallow JSON Merge Engine]
    H -->|Version-aware Write| E
    D -->|Phase 2: Trigger Sync| I[Kubernetes Sync Manager]
    I -->|Patch force-sync annotation| J[ExternalSecrets CRD]
    J -->|ESO Synchronizes| K[Native Kubernetes Secret]
    K -->|Phase 3: Reloader Watches Secret| L[Target Pods Deployment / StatefulSet]
    I -->|Poll Ready status & replicas| L
    D --> M[Audit Logger Metadata Only]
```

---

## 2. Core Architectural Principles

1. **Cloud as Source of Truth**: Cloud providers (AWS Secrets Manager, Azure Key Vault) remain the single authoritative source of truth.
2. **ESO as In-Cluster Write Authority**: SRE engineers and automation tools **never** directly write or patch `.data` in Kubernetes `Secret` resources. ESO is the sole write authority.
3. **Reloader as Restart Authority**: The application **never** directly executes `kubectl rollout restart` or modifies Pod templates. Stakater Reloader restarts only explicitly opted-in workloads.
4. **Metadata-Only Observability**: Plaintext secret values exist in memory solely for the duration of the cloud write and are strictly scrubbed from all logs, traces, exceptions, and audit records.

---

## 3. Component Responsibility Matrix

| Component | Responsibility / Role | Permitted Actions | Prohibited Actions |
| :--- | :--- | :--- | :--- |
| **AWS Secrets Manager** | Source of truth (AWS) | Store versioned JSON documents | *N/A* |
| **Azure Key Vault** | Source of truth (Azure) | Store versioned JSON documents | *N/A* |
| **`sre-secret` (CLI / UI)** | Workflow Orchestrator | Read, merge, write cloud secret; patch ESO annotations; check pod status | Never write K8s Secret data; never log/persist secret values |
| **External Secrets Operator (ESO)** | K8s Sync Authority | Read cloud secrets, create/update K8s Secret data | Direct pod restarts |
| **Stakater Reloader** | Restart Authority | Watch opted-in Secret changes, trigger rolling pod restarts | Cloud secret modifications |
| **Audit Logger** | Audit Authority | Append-only metadata event logging | Never store secret payloads or hashes |
