# sre-secret-manager

**Enterprise-Grade SRE Platform for Multi-Cloud JSON Secret Lifecycle Management, Automated External Secrets Operator (ESO) Synchronization, and Zero-Downtime Workload Rollout Verification.**

---

## 1. Executive Summary & Strategic Motivation

### The Problem & Motivation

In modern cloud-native architectures, enterprise services run across hybrid and multi-cloud environments (**AWS Secrets Manager**, **Azure Key Vault**, **AWS EKS**, and **Azure AKS**). Application secrets (database credentials, API keys, certificates, OAuth tokens) are predominantly formatted as multi-key JSON documents.

Traditional manual secret management suffers from critical operational vulnerabilities:

1. **Destructive Overwriting:** Manual edits in cloud web consoles frequently overwrite entire JSON documents, accidentally dropping unspecified keys and causing immediate service outages.
2. **Configuration Drift:** Updating a secret in AWS or Azure does not automatically propagate to running Kubernetes pods without coordinated cluster intervention.
3. **Shell History & Log Leakage:** Passing secrets via standard CLI arguments or shell commands records plain-text secrets in shell history files (`.bash_history`, `.zsh_history`) and logging platforms.
4. **Lack of Automated Recovery:** When a bad secret is deployed, restoring historical versions requires manual copy-pasting, increasing mean time to recovery (MTTR).

`sre-secret-manager` was built to replace error-prone manual operations with a secure, automated, 3-phase secret lifecycle pipeline.

---

## 2. Three-Phase Strategic Roadmap

```
+---------------------------------------------------------------------------------------------------+
|                                  sre-secret-manager PLATFORM                                      |
+---------------------------------------------------------------------------------------------------+
|                                                                                                   |
|  [ PHASE 1: ACTIVE / CORE ]                                                                       |
|  * Multi-Cloud Secret Update Automation (CLI & Modern Single-Page Portal UI)                      |
|  * AWS Region Grouping & Dynamic Azure Resource Group / Key Vault Discovery                       |
|  * Safe Shallow JSON Merge Engine (Strict preservation of unspecified keys)                       |
|  * Dry-Run Diff Previews, Metadata Audit Trails & Forward-Committed Version Rollback             |
|                                                                                                   |
|                                         |                                                         |
|                                         v (Automated Trigger / Scheduled Sync)                    |
|                                                                                                   |
|  [ PHASE 2: ESO SYNCHRONIZATION ]                                                                 |
|  * External Secrets Operator (ESO) reconciles cloud secret versions into in-cluster K8s Secrets   |
|  * Immediate on-demand reconciliation via `force-sync` annotation triggers                       |
|  * Zero manual `kubectl create/apply secret` required -- ESO is sole cluster write authority      |
|                                                                                                   |
|                                         |                                                         |
|                                         v (Automatic Secret Change Detection)                     |
|                                                                                                   |
|  [ PHASE 3: RELOADER WORKLOAD RESTART ]                                                           |
|  * Stakater Reloader monitors annotated application Deployments / StatefulSets / DaemonSets       |
|  * Detects Kubernetes Secret updates and orchestrates zero-downtime rolling pod restarts          |
|  * Platform verifies rollout health, replica readiness, and confirms end-to-end propagation      |
|                                                                                                   |
+---------------------------------------------------------------------------------------------------+
```

### Phase 1: Automated & Safe Cloud Secret Updates (Implemented)
- **Precision Cloud Writes:** Interactively or automatically update specific JSON keys in AWS Secrets Manager or Azure Key Vault without touching or risking other keys.
- **Hierarchical Cloud Discovery & Deep Search:**
  - **AWS:** Standard and top global regions categorized by geography, plus custom region support.
  - **Azure:** Interactive, credential-authenticated discovery across Azure Resource Groups, discovering filtered Key Vaults and validating data-plane permissions prior to secret operations.
  - **Key & Value Search:** Concurrently search across secret documents by specific JSON key names or values without exposing sensitive data.
- **Dry-Run Preview:** Computes shallow JSON merge diffs showing updated keys versus preserved keys before committing changes to the cloud.
- **Zero-Secret-Leakage Guarantee:** Masked interactive prompts, piped `--stdin` streams, and strict memory-only payload handling that never writes values to logs, traces, or audit records.
- **Version-Aware Rollback:** Restores any prior historical version as a new forward-committed cloud version.

### Phase 2: Automatic Cluster Synchronization via External Secrets Operator (ESO)
- **Autonomous & On-Demand Ingestion:** External Secrets Operator (ESO) manages synchronization between cloud secret stores and native in-cluster Kubernetes `Secret` objects.
- **Write Authority Isolation:** SRE operators and tools **never** directly mutate Kubernetes `Secret` data payloads. ESO remains the single write authority inside the cluster.
- **Force-Sync Coordination:** The platform patches the `force-sync` annotation on mapped `ExternalSecret` custom resources to trigger immediate reconciliation and monitors `Ready=True` conditions.

### Phase 3: Automated Pod Restarts via Stakater Reloader Across Applications
- **Universal Application Opt-In:** All target Kubernetes workloads (`Deployment`, `StatefulSet`, `DaemonSet`) configure Stakater Reloader annotations (`secret.reloader.stakater.com/reload`).
- **Zero-Downtime Rolling Restarts:** When ESO updates a Kubernetes `Secret`, Reloader detects the SHA256 configuration digest change and triggers rolling pod restarts across the cluster.
- **Verification & Readiness Health Check:** The platform continuously polls workload status, verifying that desired replicas equal ready replicas and confirming rollout success without human intervention.

---

## 3. Architecture & Component Authority Matrix

```mermaid
graph TD
    A[SRE Operator / CI-CD] -->|Phase 1: Safe Partial Update| B[sre-secret CLI / Modern UI]
    B --> C[Policy & Validation Engine]
    C --> D[Secret Workflow Engine]
    D --> E[Provider Adapters]
    E -->|boto3| F[AWS Secrets Manager]
    E -->|azure-keyvault-secrets| G[Azure Key Vault]
    D --> H[Safe Shallow JSON Merge Engine]
    H -->|Versioned Cloud Write| E
    D -->|Phase 2: Trigger Sync| I[Kubernetes Sync Manager]
    I -->|Patch force-sync| J[ExternalSecrets CRD]
    J -->|ESO Reconciles| K[Native Kubernetes Secret]
    K -->|Phase 3: Reloader Detects Change| L[Application Pods Deployment/StatefulSet]
    I -->|Poll Ready Replicas| L
    D --> M[Append-Only Metadata Audit Logger]
```

### Component Authority & Responsibility Matrix

| Component | Responsibility / Role | Permitted Actions | Prohibited Actions |
| :--- | :--- | :--- | :--- |
| **AWS Secrets Manager** | Source of truth (AWS) | Store versioned JSON documents | *N/A* |
| **Azure Key Vault** | Source of truth (Azure) | Store versioned JSON documents | *N/A* |
| **`sre-secret` (CLI / UI)** | Workflow Orchestrator | Read, merge, write cloud secrets; patch ESO triggers; monitor pod health | Never write K8s Secret data directly; never log/persist secret values |
| **External Secrets Operator (ESO)** | K8s Secret Sync Authority | Read cloud secrets; create/update in-cluster K8s `Secret` objects | Pod lifecycle restarts |
| **Stakater Reloader** | Workload Restart Authority | Watch opted-in Secret changes; trigger rolling pod restarts | Direct cloud secret manipulation |
| **Audit Logger** | Compliance & Observability | Log metadata events (actor, secret ID, version, timestamp, status) | Never store secret payloads or hashes |

---

## 4. Multi-Cloud Provider Capabilities & Semantics

| Feature | AWS Secrets Manager | Azure Key Vault | Platform Semantics & Guarantees |
| :--- | :--- | :--- | :--- |
| **SDK / Driver** | `boto3` (Python SDK) | `azure-identity` + `azure-keyvault-secrets` | Standard cloud identity chains (IAM Roles, IRSA, Managed Identity, `az login`). |
| **Discovery Workflow** | Regional grouping (US, Europe, APAC, Americas, Custom) | Hierarchical discovery: Subscriptions → Resource Groups → Key Vaults → Live Permission Validation | Dynamic runtime discovery with zero hardcoded endpoints. |
| **Secret Naming** | Hierarchical (`env/service/secret-name`) | Hyphenated alphanumeric (`env-service-secret-name`) | Automatic normalization between path notation and Key Vault requirements. |
| **Secret Format** | Top-level JSON Key-Value Object | Top-level JSON Key-Value Object | Non-JSON or malformed documents fail safely; never overwritten. |
| **Key Preservation** | Unspecified keys strictly preserved | Unspecified keys strictly preserved | Shallow merge updates only requested keys. |
| **No-Op Detection** | Skips `PutSecretValue` | Skips `set_secret` | Identical values generate zero cloud versions and trigger zero pod restarts. |
| **Rollback Model** | Forward-committed version restore | Forward-committed version restore | Restores target historical version as a new active cloud version. |

---

## 5. Prerequisites & System Requirements

### A. Local Environment
- **Python**: Python 3.12+ (Python 3.13 supported).
- **Operating System**: Linux, macOS, or Windows (WSL2 / PowerShell).

### B. Cloud Authentication (Active Terminal Sessions)
The platform integrates directly with active CLI credentials:
- **AWS**: Active session via `aws configure`, `aws sso login`, or exported `AWS_PROFILE` / IAM Role.
- **Azure**: Active session via `az login` / `DefaultAzureCredential`.

### C. Kubernetes Cluster (For Phases 2 & 3)
- **Kubeconfig**: Active `~/.kube/config` context pointing to target EKS/AKS clusters.
- **External Secrets Operator (ESO)**: Installed in the target cluster (`external-secrets.io`).
- **Stakater Reloader**: Installed in the target cluster watching application workloads.

---

## 6. Installation & Quick Start

```bash
# 1. Clone repository
git clone <repository-url>
cd secret-management

# 2. Create virtual environment
python3 -m venv .venv

# 3. Upgrade pip and install in editable mode with dev dependencies
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e ".[dev]"

# 4. Activate virtual environment
source .venv/bin/activate

# 5. Verify CLI installation
sre-secret --help
```

---

## 7. Operating Interfaces

### Option A: Modern Web UI & Forms Portal (`sre-secret ui`)

The portal runs locally, connecting directly to your active cloud CLI sessions.

```bash
sre-secret ui
```
*Launches at `http://127.0.0.1:8000` and opens in your default browser.*

```
+---------------------------------------------------------------------------------------+
|  LOCK SRE Secret Management Portal                      [ CLI Identity Active (green)] |
+---------------------------------------------------+-----------------------------------+
|  1. CLOUD PROVIDER DISCOVERY                      |  [ Partial Key Update ] Rollback  |
|                                                   |                                   |
|  Provider: [ Azure Key Vault v ]                  |  Selected Secret:                 |
|                                                   |  [ app-preprod/db-credentials   ] |
|  2. Azure Resource Group                          |                                   |
|  [ rg-wmio-preprod-01                         v ] |  2. KEYS TO UPDATE      [+Add Key]|
|                                                   |  +------------------------------+ |
|  3. Azure Key Vault                               |  | DB_PASSWORD  [ ******* ] [eye]| |
|  [ kv-wmio-preprod-01                         v ] |  | API_TOKEN    [ ******* ] [eye]| |
|                                                   |  +------------------------------+ |
|  [ OK Permissions Validated: Read & List verified]|                                   |
|  [ Discover Secrets                             ] |  [ Preview/Dry-Run ] [Apply Update]|
|                                                   |                                   |
|  Available Secrets (14)                           |  OPERATION RESULT: [ COMPLETED ]  |
|  > app-preprod/db-credentials                     |  { "state": "COMPLETED", ... }    |
|  > app-preprod/redis-auth                         |                                   |
+---------------------------------------------------+-----------------------------------+
```

#### Step-by-Step UI Workflow:
1. **Provider Selection:** Choose **AWS Secrets Manager** or **Azure Key Vault**.
2. **AWS Workflow:** Select from top global regions (or enter a custom region).
3. **Azure Workflow:**
   - Select discovered **Azure Resource Group** (searchable).
   - Select discovered **Key Vault** (searchable, showing vault URI).
   - The portal validates your identity's data-plane permissions in real-time.
4. **Discover & Search Secrets:**
   - Click **Discover Secrets** to list all accessible cloud secrets.
   - Filter secret names using the **Filter by Secret Name** input.
   - Find secrets containing a specific JSON key using **Find Secrets by Key Name**. Enter several keys separated by commas (e.g. `DB_HOST, DB_PORT`) to find secrets containing any of them.
   - Find secrets containing a specific JSON value using **Find Secrets by Value**.
5. **Partial Key Update:**
   - Select a secret from the list to populate its keys. If a key or value search was performed, the portal automatically filters and displays only the matching key-value pairs for quick and targeted updates (with a **Show All** button available to view all keys).
   - Enter new values for keys you want to change (values are masked with an eye toggle).
   - Click **+ Add Key** to stage new keys.
   - Click **Preview / Dry-Run** to verify diffs, or **Apply Safe Cloud Update** to commit.
6. **Version Rollback:**
   - Switch to the **Version Rollback** tab.
   - Inspect historical versions sorted newest to oldest.
   - Click **Execute Version Rollback** to restore a historical baseline.

---

### Option B: Command-Line Interface (CLI)

#### 1. Discovering & Listing Secrets
```bash
# AWS Secrets Manager - List all secrets
sre-secret list --provider aws --region us-west-2

# Azure Key Vault - List all secrets
sre-secret list --provider azure --vault-url https://kv-wmio-preprod-01.vault.azure.net

# Find secrets containing a specific JSON key name
sre-secret list --provider aws --region us-west-2 --contains-key B2BADMIN_PASSWORD

# Search for multiple keys at once (comma-separated; matches secrets containing ANY of the keys)
sre-secret list --provider aws --region us-west-2 --contains-key "DB_HOST,DB_PORT,B2BADMIN_PASSWORD"

# Find secrets containing a specific JSON value
sre-secret list --provider aws --region us-west-2 --contains-value "redis-prod.internal"

# Combined search by both key name and value
sre-secret list --provider azure --vault-url https://kv-wmio-preprod-01.vault.azure.net --contains-key DB_HOST --contains-value "postgres-cluster.internal"
```

#### 2. Inspecting Secret Metadata
```bash
sre-secret status --provider aws --secret prod/payments-db --region us-west-2
```

#### 3. Interactive Partial Update with Key Discovery
```bash
sre-secret update --provider aws --secret prod/payments-db --region us-west-2 --env prod
```
*Automatically queries existing keys and securely prompts for key names and masked values.*

#### 4. Automated CI/CD Pipeline Updates via Secure Stdin
```bash
echo '{"DB_PASSWORD": "secure-new-pass-2026", "PORT": 5432}' | sre-secret update \
  --provider aws \
  --secret prod/payments-db \
  --region us-west-2 \
  --stdin \
  --env prod \
  --yes \
  --json
```

#### 5. Dry-Run Preview
```bash
echo '{"DB_PASSWORD": "test-pass"}' | sre-secret preview \
  --provider aws \
  --secret prod/payments-db \
  --region us-west-2 \
  --stdin
```

#### 6. Executing Version Rollback
```bash
sre-secret rollback \
  --provider aws \
  --secret prod/payments-db \
  --version 82a17684-2661-460c-b26a-9f5cf82bb3d2 \
  --region us-west-2 \
  --yes
```

---

## 8. CLI Command Reference

| Command | Primary Options | Description |
| :--- | :--- | :--- |
| `ui` | `--host`, `--port`, `--no-browser` | Launch local Web UI Portal using active terminal credentials. |
| `list` | `-p`, `-r`, `-u`, `--prefix`, `-k / --contains-key`, `--contains-value`, `-n`, `--json` | Discover and list secrets in cloud provider, optionally filtering by key name(s) (comma-separated for multiple) or value. |
| `status` | `-p`, `-s`, `-r`, `-u`, `--json` | Inspect secret metadata, version history, and tags. |
| `preview` | `-p`, `-s`, `-r`, `-u`, `--stdin`, `--env`, `--json` | Compute dry-run preview of updated vs preserved keys. |
| `update` | `-p`, `-s`, `-r`, `-u`, `--stdin`, `--env`, `-m`, `--dry-run`, `--skip-restart`, `-y` | Interactively or automatically perform safe shallow merge update. |
| `rollback` | `-p`, `-s`, `-v`, `-r`, `-u`, `-m`, `--skip-restart`, `-y` | Restore historical version as a new active cloud secret version. |

---

## 9. Security Model & Governance

1. **Zero Secret Leakage in Logs & Traces:**
   - Secret payloads are encapsulated in `SafeSecretPayload`. String representations (`__str__`, `__repr__`) strictly output key counts and key names.
   - Exception handlers and logging sanitizers scrub potential secret strings.
2. **Safe Input Transport:**
   - Command-line arguments like `--password=value` are disallowed to protect `.bash_history`.
   - Automation uses piped JSON streams (`--stdin`).
3. **Least Privilege RBAC:**
   - Cloud operations utilize standard SDK IAM roles and Azure RBAC credentials.
   - Cluster operations require minimal RBAC (`patch` on `ExternalSecret`, read status on target workloads).
4. **Append-Only Metadata Audit Trail:**
   - Every operation logs structured audit events (actor, secret ID, provider, version IDs, updated key names, timestamp, status). Plaintext secret values are never logged.

---

## 10. Quality Assurance & Validation

```bash
# Run complete test suite (unit, integration, security leakage)
pytest tests/ -v

# Run security leakage tests specifically
pytest tests/security/test_leakage.py -v

# Run code style & type validation
ruff check src/ tests/
mypy src/
```

---

## 11. Documentation Index & Utilities

- [Architecture & Sequence Flows](docs/architecture.md)
- [Authentication & Credential Architecture](docs/authentication-and-credentials.md)
- [Security Model & Threat Mitigation](docs/security.md)
- [Operations & Runbook](docs/operations.md)
- [Developer & Operator Onboarding](docs/onboarding.md)
- [Disaster Recovery & Rollback](docs/disaster-recovery.md)