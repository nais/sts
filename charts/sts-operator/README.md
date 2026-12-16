# sts-operator

Helm chart for deploying [`sts-operator`](../../sts-operator/README.md), which
registers `OAuthClient` and `OAuthImpersonation` resources with STS and manages
application ConfigMaps (see the operator README for CRD examples and status
details). Includes the [sts-operator-crds](../sts-operator-crds/README.md) chart
as a local dependency so the operator and CRDs share one release.

## Install

From the repository root, build the local dependency and install:

```shell
mise exec -- helm dependency build ./charts/sts-operator
mise exec -- helm upgrade --install sts-operator ./charts/sts-operator \
  --namespace nais-system --create-namespace \
  --set config.clusterName=dev-gcp \
  --set config.stsBaseUrl=https://sts.example.com \
  --set ingress.host=sts-operator.example.com \
  --values operator-network.yaml \
  --set image.tag=<operator-image-tag>
```

The authserver must have a matching `environments[]` entry whose registrator
references this cluster's issuer, `serviceAccount.name` in the release
namespace, and this operator's HTTPS `/jwks` URL. `authToken.audience` must
match that issuer's `expectedAudience` (default `nais`). See
[Configuration](../../docs/configuration.md#client-authentication-modes) for the
authserver side.

## Key values

See [values.yaml](values.yaml) for all defaults.

| Value | Purpose |
|-------|---------|
| `config.clusterName` | Cluster name (required). |
| `config.stsBaseUrl` | STS issuer URL (required). |
| `config.logLevel` | Operator log level (default `info`). |
| `config.maxConcurrentReconciles` | Concurrent reconciles (default `20`). |
| `config.syncInterval` | Periodic re-registration and ConfigMap refresh interval (default `1m`). |
| `authToken.audience` | Projected STS bearer token audience (default `nais`). |
| `authToken.expirationSeconds` | Projected token lifetime (default `3600`). |
| `serviceAccount.create` / `name` | ServiceAccount used by the operator and RBAC binding. |
| `ingress.enabled` / `host` | Exposes `/jwks` over HTTPS (default class `internal-haproxy`). |
| `podMonitor.enabled` | Creates a Prometheus `PodMonitor` when the CRD exists. |
| `fqdnNetworkPolicy.enabled` | Allows TCP 443 egress to `config.stsBaseUrl` via GKE `FQDNNetworkPolicy`. |
| `networkPolicy.enabled` | Restricts egress and allows DNS/API access (default `true`). |
| `networkPolicy.apiServerCidrs` | Kubernetes API server CIDRs allowed on TCP 443. |
| `networkPolicy.dnsCidrs` | Additional DNS CIDRs allowed on UDP/TCP 53. |
| `networkPolicy.egress` | Additional standard `NetworkPolicy` egress rules. |

## Operational notes

- **Single replica only:** The Deployment uses one replica, `Recreate` updates,
  and no leader election because signing keys are generated in memory on
  startup (see [Registrator JWKS](../../docs/architecture.md#registrator-jwks)).
  Never scale past one replica or run two operators for the same cluster.
- **RBAC and ConfigMap labels:** The chart grants cluster-wide access to
  `OAuthClient`, `OAuthImpersonation`, `ConfigMap`, and `Event` resources (no
  Secrets or token creation). Managed ConfigMaps carry
  `app.kubernetes.io/managed-by: sts-operator`; removing that label hides the
  ConfigMap from the operator's cache and causes reconciliation collisions.
- **Fasit:** [Feature.yaml](Feature.yaml) wires cluster name, STS URL, JWKS
  host, image tag, and API/DNS CIDRs.

## Network access

The egress `NetworkPolicy` allows DNS pods labeled `k8s-app: kube-dns` or
`k8s-app: node-local-dns` in `kube-system` on UDP/TCP 53. Supply your cluster's
API server (and, if needed, DNS service/node-local) CIDRs:

```yaml
# operator-network.yaml (replace with your cluster's CIDRs)
networkPolicy:
  apiServerCidrs: [192.0.2.1/32]
  dnsCidrs: [192.0.2.53/32]
```

With the default empty `apiServerCidrs`, API access relies on another policy.
For clusters without GKE's `FQDNNetworkPolicy`, allow egress to STS via
`networkPolicy.egress` (or set `networkPolicy.enabled: false` locally).

## CRD lifecycle

CRDs come from the local [sts-operator-crds](../sts-operator-crds/README.md)
dependency and update on every chart upgrade. Note that `helm rollback` reverts
both the operator and the CRD schema; to roll back only the operator binary,
upgrade with the current chart and an older `image.tag`.
