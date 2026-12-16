# Configuration

`sts-authserver` reads a single YAML file (default `config.yaml`; override with
`CONFIG_FILE`). Unknown fields and multi-document YAML files are rejected. If
the `DATABASE_URL` environment variable is set and nonempty, it overrides
`databaseUrl` in the file.

## Overrides

If `CONFIG_OVERRIDES_FILE` is set, STS reads a second YAML file and applies its
fields on top of the main config before validation. Only fields in the
[`Overrides`](../sts-authserver/internal/sts/overrides.go) struct are allowed
(same layout as the main config); any other field is rejected. Maps and lists
replace the base value instead of merging.

A missing or empty file means no overrides. Overrides are read at startup only,
so restart pods after changing them.

The Helm chart's `FQDNNetworkPolicy` is rendered from Helm values only. The
process that writes the overrides should also create its own
`FQDNNetworkPolicy` allowing egress to the hosts it adds. Policies selecting the
same pods are additive. See the
[chart README](../charts/sts-authserver/README.md#config-overrides) for the pod
labels to select.

See [`sts-authserver/config.example.yaml`](../sts-authserver/config.example.yaml)
for a complete local configuration. When deploying with Helm, the chart's
`config` values map verbatim to these fields. See
[charts/sts-authserver](../charts/sts-authserver/README.md) for Helm database
and Secret wiring.

## Reference

### Server

| Field | Default | Required | Notes |
|-------|---------|----------|-------|
| `bindAddress` | `:8080` | | Public HTTP listener. |
| `internalBindAddress` | `:8081` | | Internal health and metrics listener. |
| `databaseUrl` | | Yes* | PostgreSQL connection URL (*optional when `DATABASE_URL` is set). |
| `encryptionKeyFile` | | Yes | Path to a file containing a base64-encoded 32-byte key for encrypting signing keys in PostgreSQL. |
| `logLevel` | `info` | | Log level (`debug`, `info`, `warn`, `error`). |
| `logFormat` | `text` | | `text` or `json`. |
| `additionalCAFile` | | | Optional PEM file appended to system roots (used for local k3d). Upstream TLS verification remains enabled. |

### Authorization server (`authorizationServer`)

| Field | Default | Required | Notes |
|-------|---------|----------|-------|
| `issuer` | | Yes | STS issuer URL (HTTPS, or HTTP on localhost/loopback). |
| `tokenExpiry` | `15m` | | Positive duration for issued access tokens (`config.example.yaml` uses `1h`). |
| `signingAlg` | `ES256` | | `ES256` or `ML-DSA-44` for newly rotated signing keys. |
| `externalIssuers` | `{}` | | Map of `alias: {issuer, discoveryUrl}` for external subject-token issuers. `discoveryUrl` is optional. Must not reuse any `clientAuthIssuers` URL or alias. |
| `clientAuthIssuers` | | Yes | Named issuer definitions referenced by environments (unique issuer URLs). |
| `environments` | | Yes | At least one cluster environment. |

### Client authentication issuers (`authorizationServer.clientAuthIssuers.<name>`)

| Field | Default | Required | Notes |
|-------|---------|----------|-------|
| `issuer` | | Yes | Trusted assertion issuer URL (HTTPS, or HTTP on localhost/loopback). |
| `discoveryUrl` | | | Full metadata URL to use when the issuer host is unreachable. See [Discovery URL override](#discovery-url-override). |
| `alias` | | Yes | Alias written to `urn:nais:idp_alias` when tokens from this issuer are exchanged. |
| `mode` | | Yes | `workload` or `impersonation`. |
| `expectedAudience` | `nais` | | Sole accepted `aud` for client assertions, registration bearer tokens, and subject tokens from this issuer. |
| `maxTokenLifetime` | `1h` | | Maximum allowed token lifetime (`exp - iat`), plus 1 minute of tolerance. |
| `claimMappings.client.namespace` | `kubernetes.io.namespace` | | Dotted claim path resolving the client's namespace (`workload` mode). |
| `claimMappings.client.name` | `kubernetes.io.serviceaccount.name` | | Dotted claim path resolving the client's name (`workload` mode). |
| `claimMappings.impersonator.subject` | | In `impersonation` mode | Dotted claim path resolving the impersonator's subject. |

### Environments (`authorizationServer.environments[]`)

| Field | Default | Required | Notes |
|-------|---------|----------|-------|
| `name` | | Yes | Unique lowercase name; forms the prefix of every `<env>:<namespace>:<name>` client ID. |
| `clientAuthIssuers` | | Yes | Nonempty list of `clientAuthIssuers` names trusted for this environment. |
| `registrator.issuerRef` | | Yes | Name of a `workload`-mode issuer in `clientAuthIssuers` trusted by this environment. |
| `registrator.subject` | | Yes | Expected `sub` of the registrator's bearer token. |
| `registrator.registratorJwksUri` | | Yes | JWKS URL used to verify software statements (HTTPS, or HTTP on localhost/loopback). See [Registrator JWKS](architecture.md#registrator-jwks). |
| `registrator.signingAlg` | | Yes | Required statement signing algorithm (`RS/PS/ES256|384|512`, `ML-DSA-44|65|87`). |

## Client authentication modes

Define each issuer once under `clientAuthIssuers` and reference it from the
environments that trust it:

```yaml
authorizationServer:
  clientAuthIssuers:
    cluster-dev:
      issuer: https://kubernetes.dev.example.com
      alias: kubernetes
      mode: workload
    cluster-prod:
      issuer: https://kubernetes.prod.example.com
      alias: kubernetes
      mode: workload
    employee:
      issuer: https://identity.example.com
      alias: employee
      mode: impersonation
      expectedAudience: sts
      maxTokenLifetime: 2h
      claimMappings:
        impersonator:
          subject: sub

  environments:
    - name: dev
      clientAuthIssuers: [cluster-dev, employee]
      registrator:
        issuerRef: cluster-dev
        subject: system:serviceaccount:nais-system:sts-operator
        registratorJwksUri: https://operator.dev.example.com/jwks
        signingAlg: ES256
    - name: prod
      clientAuthIssuers: [cluster-prod, employee]
      registrator:
        issuerRef: cluster-prod
        subject: system:serviceaccount:nais-system:sts-operator
        registratorJwksUri: https://operator.prod.example.com/jwks
        signingAlg: ES256
```

- **`workload` mode:** Resolves the client from the verified issuer and the
  mapped namespace/name claims (any `client_id` parameter in the request is
  ignored). Claim paths support dotted keys like `kubernetes.io` (longest key
  match wins; full JSONPath is not supported).
- **`impersonation` mode:** Requires a `client_id` parameter. The target client
  must list the mapped impersonator subject in its `allowed_impersonators`
  policy, its environment must reference the impersonation issuer, and the
  subject token cannot be an STS-issued token (impersonation can only start a
  call chain).

Key trust rules:
- Issuers are only discovered and trusted when referenced by at least one
  environment. An issuer trusted only in `dev` cannot authenticate or
  impersonate a `prod` client.
- Registrator bearer tokens must match `registrator.issuerRef` and
  `registrator.subject`. Each `(issuerRef, subject)` pair must uniquely identify
  one environment.

## Environments

Treat environment names and their issuers as immutable once clients are
registered, since client IDs are `<environment>:<namespace>:<name>`. Because
registration expands consumer policies across every configured environment,
re-register clients after adding or removing an environment.

## Subject token issuers

STS accepts subject tokens from:
1. Any `clientAuthIssuers` definition referenced by an environment (enforcing
   its `expectedAudience` and `maxTokenLifetime`, and using its `alias`).
2. External issuers configured under `externalIssuers`:

```yaml
authorizationServer:
  externalIssuers:
    identity:
      issuer: https://identity.example.com
    internal:
      issuer: https://identity.internal.example
      discoveryUrl: https://identity.example.com/internal/.well-known/openid-configuration
```

Exchanged tokens record the original issuer and alias in `urn:nais:idp` and
`urn:nais:idp_alias` and preserve them across chained exchanges. Keep aliases
stable so downstream workloads don't couple to exact issuer URLs.

### Discovery URL override

By default STS fetches issuer metadata from
`<issuer>/.well-known/openid-configuration`, falling back to
`<issuer>/.well-known/oauth-authorization-server`. If the issuer host is not
reachable but its metadata is published elsewhere, set `discoveryUrl` to the
full metadata URL. The document's `issuer` must still equal the configured
`issuer`, and its `jwks_uri` must be reachable from STS.

## Signing-key encryption

`encryptionKeyFile` must contain a base64-encoded 32-byte key shared by all
replicas using the same database. If the key does not match the encrypted keys
in PostgreSQL, startup fails rather than silently overwriting them.

To recover after losing the encryption key (or restoring a database backup into
an environment with a different key), clear the stored keys and restart STS:

```sql
DELETE FROM rotatable_signing_keys;
```

STS generates a fresh key set on startup. Tokens signed by the deleted keys fail
validation once recipients refresh `/jwks`.
