# sts-operator

Kubernetes operator that reconciles `OAuthClient` and `OAuthImpersonation`
resources (`nais.io/v1`), registers them with STS via signed software
statements, and maintains each client's application ConfigMap.

## Custom resources

### OAuthClient

```yaml
apiVersion: nais.io/v1
kind: OAuthClient
metadata:
  name: workload-b
  namespace: team-b
spec:
  configMapName: sts-workload-b
  authorizationPolicy:
    namespaces:
      - name: team-a
        clients:
          - name: workload-a
            roles: [x, y]
```

This lets `workload-a` in `team-a` request tokens for `workload-b` with roles
`x` and `y`.

- Set `authorizationPolicy.allowAll: true` to allow any registered client
  (without roles; a matching `clients` entry still adds its roles).
- Omit `authorizationPolicy` to deny all callers.
- Each namespace entry requires at least one entry under `clients`.
- `spec.configMapName` is required and immutable (DNS subdomain, 1–253 chars).
  To rename it, delete and recreate the `OAuthClient`. The operator never adopts
  an existing ConfigMap owned by another resource or missing its
  `app.kubernetes.io/managed-by: sts-operator` label.

See the [API types](api/nais.io/v1/),
[CRD manifests](config/crd/bases/), and
[example resources](config/examples/oauth-client-sample.yaml).

### OAuthImpersonation

```yaml
apiVersion: nais.io/v1
kind: OAuthImpersonation
metadata:
  name: workload-b
  namespace: team-b
spec:
  allowedSubjects:
    - person@nais.io
```

An `OAuthImpersonation` grants the listed subjects permission to impersonate the
`OAuthClient` with the same name and namespace. The operator registers the
impersonators alongside the client, copies the client's `Ready` condition to the
impersonation, and sets the `OAuthClient` as its owner so deleting the client
cleans up its impersonation.

`status.impersonation.subjectCount` on the `OAuthClient` (and the `Impersonators`
wide column) reports how many subjects are currently registered.

## ConfigMaps and status

For each `OAuthClient`, the operator writes a ConfigMap in the same namespace
with:

- `STS_CLIENT_ID`
- `STS_WELL_KNOWN_URL`
- `STS_ISSUER`
- `STS_JWKS_URI`
- `STS_TOKEN_ENDPOINT`

Private signing keys never appear in application ConfigMaps. Resources use the
finalizer `sts-operator.nais.io/finalizer` and emit metrics prefixed with
`oauth_client_`.

The `Ready` condition reflects the last reconciliation, not live STS
availability. Always check that `status.conditions[].observedGeneration` matches
`metadata.generation` (`kubectl wait --for=condition=Ready` does not check
this).

## Configuration

| Environment variable | Description |
|----------------------|-------------|
| `CLUSTER_NAME` | Cluster name (required). |
| `STS_BASE_URL` | STS base URL (required). |
| `AUTH_TOKEN_PATH` | Bearer token file (default `/var/run/secrets/nais.io/sts/token`). |
| `LOCAL_SERVICE_ACCOUNT` | Local debugging only: request `namespace/name` tokens via kubeconfig instead of reading a file. |
| `MAX_CONCURRENT_RECONCILES` | Max concurrent reconciles (default `20`). |
| `SYNC_INTERVAL` | Periodic re-registration and ConfigMap refresh interval (default `1m`). |
| `METRICS_ADDR` | Metrics bind address (default `:8181`). |
| `PROBE_ADDR` | Health probe bind address (default `:8180`). |
| `JWKS_ADDR` | Public signing-key bind address (default `:8182`). |
| `LOG_LEVEL` | Log level (default `info`). |

The operator generates an in-memory signing key on startup, serves its public
key at `/jwks` (see [Registrator JWKS](../docs/architecture.md#registrator-jwks)),
and re-syncs clients and ConfigMaps every `SYNC_INTERVAL` (spec
changes trigger an immediate sync).

## Development

### Code generation

Edit API types under `api/nais.io/v1/` and run:

```shell
mise run sts-operator:generate
```

This regenerates deepcopy methods, CRDs under `config/crd/bases/`, and the
packaged CRD templates in `charts/sts-operator-crds/templates/`. Never edit
generated CRD YAML by hand.

### Local debugging with k3d

From the repository root, `mise run dev` sets up a local k3d cluster, installs
CRDs and sample workloads, starts PostgreSQL and the mock issuer, and runs both
`sts-authserver` and `sts-operator` on your host.

- Kubeconfig and CA are written to `sts-operator/.local/` without touching your
  default kubectl context.
- Set `K3D_API_PORT` before creating the cluster to change the default API port
  (`127.0.0.1:6553`) and update `sts-authserver/config.k3d.yaml` to match.
- For IntelliJ, run `mise run dev:setup` first, then launch **STS Local** from
  `.run/` (don't run `mise run dev` at the same time; they share ports).
- Locally, the operator runs `cmd/sts-operator-local` (using `TokenRequest` via
  kubeconfig); production uses `cmd/sts-operator`.

Inspect the sample resources:

```shell
kubectl --kubeconfig=sts-operator/.local/kubeconfig -n sts-demo get oauthclients,oauthimpersonations,configmaps
```

Tear down the k3d cluster when done:

```shell
mise run dev:k3d:down
```

## Deployment

Install via the [sts-operator Helm chart](../charts/sts-operator/README.md).
The Dockerfile builds from the repository root so it can include the sibling
`sts-authserver/api` module:

```shell
docker build -f sts-operator/Dockerfile .
```

For branch deployments to `dev-nais`, see [Branch deployments](../docs/deployment.md).
