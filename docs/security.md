# Security Model & Threat Mitigation

## Non-Negotiable Security Controls

1. **Zero Secret Leakage in Logs & Traces**:
   - Secret payloads are encapsulated in `SafeSecretPayload`. `__repr__` and `__str__` only emit key names and counts.
   - All logging filters and exception handlers scrub potential sensitive strings.
   - Key and value search operations inspect JSON payloads strictly in memory and return matched secret IDs without logging or persisting secret values.
2. **Safe Input Transport**:
   - Interactive CLI uses `typer.prompt(..., hide_input=True)`.
   - Automation uses piped JSON via standard input (`--stdin`).
   - Flags like `--password=value` or CLI argument values are strictly disallowed to prevent shell history recording.
3. **Least Privilege Cloud & Cluster RBAC**:
   - Uses default AWS/Azure SDK credential chains (IAM roles, IRSA, Workload Identity).
   - Kubernetes cluster operations only require `patch` on `externalsecrets.external-secrets.io/force-sync`, read metadata on target `Secret`, and read rollout status on opted-in `Deployment/StatefulSet/DaemonSet`.
4. **Append-Only Metadata Audit**:
   - Every operation records operator identity, timestamps, secret name, provider, updated key names, previous/new version IDs, target clusters, and outcome.
   - **Never** stores values or payload hashes.

For a detailed breakdown of SDK credential resolution and the local Web UI session model, see [Authentication & Credential Architecture](authentication-and-credentials.md).
