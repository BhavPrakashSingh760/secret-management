# Operations & Runbook Guide

## Available Commands

### 1. Discovering / Listing Secrets
```bash
# List secrets in AWS Secrets Manager (e.g. us-west-2)
sre-secret list --provider aws --region us-west-2

# List secrets in Azure Key Vault
sre-secret list --provider azure --vault-url https://kv-wmio-preprod-01.vault.azure.net

# Find secrets containing a specific JSON key name
sre-secret list --provider aws --region us-west-2 --contains-key B2BADMIN_PASSWORD

# Find secrets containing a specific JSON value
sre-secret list --provider aws --region us-west-2 --contains-value "redis-prod.internal"

# Combined search by both key name and value
sre-secret list --provider azure --vault-url https://kv-wmio-preprod-01.vault.azure.net --contains-key DB_HOST --contains-value "postgres-cluster.internal"
```

### 2. Inspecting Secret Metadata
```bash
sre-secret status --provider aws --secret int-preprod-01-aw-uswest2-int-preprod-01-wmio-01-elasticache-secret --region us-west-2
```

### 3. Interactive Secret Update (Displays Existing Keys First!)
```bash
sre-secret update --provider aws --secret TLM/Automation/Credentials --region us-west-2 --env nonprod
```
The CLI automatically loads existing keys in the secret (e.g., `[i] Existing keys in secret: API_TOKEN, DB_PASSWORD, HOST, USERNAME`) and prompts you for which key you want to update, masking your input securely.

### 4. Automated Update via Secure Stdin
```bash
echo '{"DB_PASSWORD": "my-new-secure-value"}' | sre-secret update \
  --provider aws \
  --secret int-preprod-01-aw-uswest2-int-preprod-01-wmio-01-elasticache-secret \
  --region us-west-2 \
  --stdin \
  --mapping config/secret-mappings.example.yaml
```

### 5. Preview / Dry-Run
```bash
echo '{"DB_PASSWORD": "test"}' | sre-secret preview --provider aws --secret my-secret --stdin
```

### 6. Version Rollback
```bash
sre-secret rollback \
  --provider aws \
  --secret my-secret \
  --version 82a17684-2661-460c-b26a-9f5cf82bb3d2 \
  --mapping config/secret-mappings.example.yaml
```
