# sts-authserver

Helm chart for deploying [`sts-authserver`](../../sts-authserver/README.md)
(the Nais STS authorization server), with an optional CloudNativePG database via
the [`nais-postgresql`](https://github.com/nais/helm-charts/tree/main/charts/nais-postgresql)
subchart.

## Install

From the repository root:

```shell
mise exec -- helm dependency build ./charts/sts-authserver
mise exec -- helm upgrade --install sts ./charts/sts-authserver \
  --namespace nais-system --create-namespace \
  --values my-values.yaml
```

The chart's `config` block maps directly to the authserver's `config.yaml`. See
[Configuration](../../docs/configuration.md) for all fields.

## Key values

See [values.yaml](values.yaml) for all defaults.

| Value | Purpose |
|-------|---------|
| `config` | Authserver YAML configuration (mounted from a Secret). |
| `autoscaling` | HPA settings (default `minReplicas: 2`, `maxReplicas: 4`). |
| `ingress` | Exposes the public listener (default class `internal-haproxy`). |
| `fqdnNetworkPolicy.enabled` | Allows HTTPS egress to registrator JWKS and external issuer hosts when GKE's `FQDNNetworkPolicy` API is available. |
| `fqdnNetworkPolicy.extraHosts` | Additional egress hosts (for example, JWKS hosts that differ from the issuer host). |
| `postgresqlEnabled` | Deploy the `nais-postgresql` subchart and wire `DATABASE_URL` automatically (default `true`). |
| `postgresql.fullnameOverride` | CNPG Cluster name, max 50 chars (default `sts-db`). Required when `postgresqlEnabled: true`. |

## Database credentials

The `nais-postgresql` dependency is aliased as `postgresql`. After bumping its
version in `Chart.yaml`, run `helm dependency update charts/sts-authserver` and
commit `Chart.lock` (the target version must already be published).

- **With `postgresqlEnabled: true`:** The chart sets `DATABASE_URL` from the
  CNPG-generated `<postgresql.fullnameOverride>-app` Secret (`uri` key) so no
  database password is stored in Helm values or the config Secret. Multiple
  releases in the same namespace need distinct `postgresql.fullnameOverride`
  values. Restart authserver pods after rotating database credentials.
- **With `postgresqlEnabled: false`:** Provide `config.databaseUrl` for an
  external PostgreSQL instance instead.

## Signing-key encryption Secret

On first install, the chart generates a 32-byte encryption key and stores it in
the Secret `<fullname>-encryption-key` (retained on uninstall). Subsequent
upgrades reuse the stored key.

Deleting this Secret causes the next upgrade to generate a new key that cannot
decrypt existing signing keys in PostgreSQL. See
[Signing-key encryption](../../docs/configuration.md#signing-key-encryption) for
recovery steps.
