# Disaster Recovery & Rollback Guide

## Version-Aware Rollback

`sre-secret-manager` performs rollbacks by creating a **new, forward-committed version** containing the exact JSON payload of the historical baseline version.

1. **Identify the desired historical version ID**:
   ```bash
   sre-secret status --provider aws --secret <secret-id>
   ```
2. **Execute Rollback**:
   ```bash
   sre-secret rollback --provider aws --secret <secret-id> --version <target-version-id> --mapping config/secret-mappings.yaml
   ```
3. **ESO & Reloader Re-synchronization**:
   The rollback command automatically patches the ESO `force-sync` annotation on all mapped ExternalSecrets and monitors workload rollout until all healthy pods are ready.

## Handling Partial Multi-Cluster Rollout Failures
If ESO synchronizes but a workload fails readiness (e.g. CrashLoopBackOff due to bad credentials), the platform reports `ROLLOUT_FAILED` or `PARTIAL_SUCCESS`. It **does not** automatically revert cloud secrets to prevent cascading drift across other dependent clusters. SRE engineers can inspect pod logs and issue an approved rollback to the prior version.
