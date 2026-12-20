# Authentication & Credential Architecture

This document provides a comprehensive technical overview of how **sre-secret-manager** handles cloud authentication and credentials in both the Single-Page Web UI and the CLI. Use this guide to explain the platform's security and credential model to your engineering, security, and SRE teams.

---

## 1. Executive Summary & Core Principles

The foundational design principle of `sre-secret-manager` is **Zero Credential Ingestion & Local Session Inheritance**:

1. **No Cloud Credentials in the UI:** The Web UI never asks for, accepts, or stores passwords, access keys, client secrets, or OAuth tokens.
2. **Localhost Binding:** The Web UI backend (`http://127.0.0.1:8000`) runs strictly as a local process inside the SRE operator's terminal session.
3. **Native SDK Credential Chains:** Cloud authentication is delegated entirely to the official cloud SDKs (`boto3` for AWS and `azure-identity` for Azure), inheriting whatever active terminal identity or SSO session the operator already authenticated.
4. **Least-Privilege & Enterprise RBAC Compliance:** Every action executed via the UI or CLI is governed by the operator's existing IAM policies / Azure Entra ID role assignments.

---

## 2. Authentication Architecture Flow

```mermaid
sequenceDiagram
    autonumber
    actor SRE as SRE Operator (Browser)
    participant UI as SRE Web UI (127.0.0.1:8000)
    participant API as FastAPI Local Backend
    participant SDK as Cloud SDKs (boto3 / azure-identity)
    participant Cloud as AWS / Azure Control & Data Plane

    Note over SRE,SDK: Operator authenticates terminal beforehand (aws sso login / az login)
    SRE->>UI: Selects Provider (AWS / Azure) & Region/Vault
    UI->>API: REST Request (No credentials sent in payload)
    API->>SDK: Invokes SDK Client (boto3.client / DefaultAzureCredential)
    SDK->>Cloud: Acquires tokens from local cache / STS / ARM
    Cloud-->>SDK: Authenticated response (Resource Groups, Vaults, Secrets)
    SDK-->>API: Provider SecretMetadata / Values
    API-->>UI: Masked/Inspected key metadata & JSON diff preview
```

---

## 3. AWS Credential Model

### Resolution Chain
When operating against **AWS Secrets Manager**, the backend initializes `boto3.client("secretsmanager", region_name=region)`. The client traverses the standard AWS Default Credential Chain in order:

```
1. Environment Variables (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN)
2. AWS SSO / IAM Identity Center Cache (~/.aws/sso/cache/)
3. Named Profiles (~/.aws/credentials & ~/.aws/config or $AWS_PROFILE)
4. Amazon EKS Pod Identity / IAM Roles for Service Accounts (IRSA)
5. EC2 Instance Metadata Service (IMDSv2)
```

### UI Workflow for AWS
- **Region Selection:** The UI provides top AWS regions grouped by geography (US, Europe, Asia Pacific) or allows custom region entry.
- **Dynamic Client Creation:** When the operator selects a region or queries a secret, the backend creates a scoped `boto3` client using the operator's active AWS session for that region.
- **Required AWS IAM Permissions:**
  - `secretsmanager:ListSecrets`
  - `secretsmanager:DescribeSecret`
  - `secretsmanager:GetSecretValue`
  - `secretsmanager:PutSecretValue`
  - `secretsmanager:CreateSecret` (non-production only, if creating new secrets)
  - `secretsmanager:ListSecretVersionIds`

---

## 4. Azure Credential & Discovery Model

### Resolution via `DefaultAzureCredential`
For **Azure Key Vault**, the platform uses `azure.identity.DefaultAzureCredential`, resolving credentials through:

```
1. Azure CLI active login (~/.azure/accessToken.json from 'az login')
2. Environment Variables (AZURE_CLIENT_ID, AZURE_TENANT_ID, AZURE_CLIENT_SECRET)
3. Azure Workload Identity / Managed Identity (when running in Azure AKS / VM)
4. Azure PowerShell / Azure Developer CLI
```

### Azure Control-Plane Discovery Workflow
The UI features automated hierarchy discovery without requiring operators to manually lookup Vault URLs:

1. **OAuth2 ARM Token Acquisition:**
   - [`AzureDiscoveryService`](../src/sre_secret_manager/providers/azure/discovery.py) calls `DefaultAzureCredential().get_token("https://management.azure.com/.default")`.
2. **Resource Group Discovery (`GET /api/azure/resource-groups`):**
   - Queries `https://management.azure.com/subscriptions/{subId}/resourcegroups` across all accessible subscriptions with automatic `nextLink` pagination.
3. **Key Vault Discovery (`GET /api/azure/key-vaults`):**
   - Queries `https://management.azure.com/subscriptions/{subId}/resourceGroups/{rg}/providers/Microsoft.KeyVault/vaults`.
4. **Data-Plane Access Validation (`POST /api/azure/validate-vault`):**
   - Instantiates `SecretClient(vault_url=..., credential=DefaultAzureCredential())`.
   - Probes `client.list_properties_of_secrets(max_page_size=1)` to validate data-plane RBAC permissions (`Key Vault Secrets User` / `Key Vault Secrets Officer`) before allowing write operations.

---

## 5. Kubernetes Credential Model (ESO & Reloader)

When triggering External Secrets Operator (ESO) synchronization and monitoring Stakater Reloader pod rollouts:

- The backend loads credentials via `kubernetes.config.load_kube_config(context=k8s_context)`.
- It reads the local `~/.kube/config` and respects the selected cluster context.
- Required Kubernetes RBAC permissions:
  - `patch` on `externalsecrets.external-secrets.io` (for `force-sync` annotation)
  - `get` on `secrets` (read metadata only to confirm version synchronization)
  - `get`, `list`, `watch` on `apps/deployments`, `apps/statefulsets`, `apps/daemonsets` (to verify zero-downtime rolling restart readiness)

---

## 6. Security Guarantees & Threat Analysis

| Threat / Risk | Platform Mitigation |
| :--- | :--- |
| **Credential Interception via Browser** | **Zero UI Credentials:** Browser never transmits cloud access keys or credentials over HTTP. |
| **Cross-Site Request Forgery (CSRF)** | Localhost binding (`127.0.0.1`), explicit CORS policies, and no ambient browser cookies. |
| **Accidental Secret Logging** | Payloads are encapsulated in [`SafeSecretPayload`](../src/sre_secret_manager/security/redaction.py); `repr()` and `str()` only display key names and counts. |
| **Privilege Escalation** | Operations fail immediately if the operator's active CLI session lacks the required cloud IAM/RBAC policy. |
| **Multi-Tenant / Accidental Overwrite** | Safe shallow JSON merge computes explicit diffs and displays dry-run previews before committing. |

---

## 7. Team Troubleshooting & Pre-requisites

### Preparing Your Local Environment

Before starting the UI with `sre-secret-manager ui`, authenticate your terminal with your organization's standard tooling:

#### For AWS:
```bash
# Option A: AWS SSO / IAM Identity Center
aws sso login --profile my-sre-profile
export AWS_PROFILE=my-sre-profile

# Option B: Standard AWS CLI
aws sts get-caller-identity
```

#### For Azure:
```bash
# Log in via Azure CLI
az login

# Verify active subscription and permissions
az account show
```

#### For Kubernetes:
```bash
# Verify active context
kubectl config current-context
```

---

## 8. Common Error Messages & Resolutions

| Error in UI / CLI | Root Cause | Solution |
| :--- | :--- | :--- |
| `Azure authentication failed. Ensure you are logged in via 'az login'` | Expired or missing Azure CLI session | Run `az login` in your terminal and restart the UI or refresh. |
| `AWS Access Denied / Signature Expired` | Expired AWS SSO or temporary STS session token | Run `aws sso login` or refresh your AWS profile credentials. |
| `403 Forbidden on Key Vault Data Plane` | You have ARM subscription access but lack Key Vault Data Plane RBAC | Request the `Key Vault Secrets Officer` or `Key Vault Secrets User` role on the specific Key Vault. |
| `Failed to connect to Kubernetes cluster` | `~/.kube/config` context is unreachable or expired | Verify `kubectl cluster-info` and check your VPN/cluster connectivity. |
