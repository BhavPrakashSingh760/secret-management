# Onboarding Guide

## 1. Registering an ExternalSecret Target Mapping
Create an entry in your mappings YAML file (e.g. `config/secret-mappings.yaml`):

```yaml
mappings:
  - secret_id: "int-preprod-01-aw-uswest2-int-preprod-01-wmio-01-elasticache-secret"
    provider: "aws"
    environment: "nonprod"
    targets:
      - cluster: "eks-preprod-uswest2"
        namespace: "wmio"
        external_secret_name: "wmio-elasticache-es"
        target_k8s_secret_name: "wmio-elasticache-secret"
        restart_enabled: true
        workloads:
          - kind: "Deployment"
            name: "wmio-backend"
            expected_reloader_annotation: "secret.reloader.stakater.com/reload"
```

## 2. Workload Reloader Opt-In
Ensure your target `Deployment`, `StatefulSet`, or `DaemonSet` includes the Reloader annotation:

```yaml
metadata:
  annotations:
    secret.reloader.stakater.com/reload: "wmio-elasticache-secret"
```
