# Architecture

Nais STS consists of two services backed by PostgreSQL:

- **`sts-authserver`:** the OAuth 2.1 authorization server that verifies
  workload assertions and subject tokens, checks authorization policies, and
  signs short-lived access tokens.
- **`sts-operator`:** the Kubernetes operator (acting as a **registrator**)
  that watches `OAuthClient` and `OAuthImpersonation` resources, registers them
  with STS via signed software statements, and maintains application ConfigMaps.

## Components

### Registration

Kubernetes issues a projected service account token to the registrator
(`sts-operator`). The registrator authenticates with that token and submits each
client and its authorization policy inside a signed software statement.

```mermaid
flowchart LR
  K[Workload issuer] -->|Identity token| R[Registrator / sts-operator]
  R -->|Identity token and signed statement| S[STS]
```

### Token issuance and use

A consumer workload authenticates to STS with its own identity token and
supplies a subject token to exchange. Consumers present the issued STS token
directly to targets; STS is not in the request data path.

```mermaid
flowchart LR
  K[Kubernetes API server]
  I[External issuer]
  S[STS]

  subgraph W[Workloads]
    C[Consumer] -->|Request with access token| T[Target]
  end

  K -->|Workload identity token| C
  I -.->|Subject token for exchange| C
  S <-->|Token request / access token| C
```

### Shared storage

Authserver replicas share client registrations, authorization policies, and
encrypted signing keys in PostgreSQL. Each replica keeps an in-memory snapshot
for fast token issuance.

```mermaid
flowchart TB
  A["STS replica 1<br/>Local snapshots"] <-->|Read and write| P[(PostgreSQL)]
  B["STS replica 2<br/>Local snapshots"] <-->|Read and write| P
```

## Project layout

```text
sts-authserver/        Authorization server (Go module)
  api/                 Shared registration & discovery Go module
  cmd/                 Server binary, local seed, load & benchmark tools
  internal/            OAuth grants, registration, PostgreSQL store, snapshot cache
sts-operator/          Kubernetes operator (Go module)
  api/                 CRD Go types (nais.io/v1: OAuthClient, OAuthImpersonation)
charts/                Helm charts (sts-authserver, sts-operator, sts-operator-crds)
docs/                  Guides and ADRs
observability/         Local Grafana dashboard and Prometheus config
hack/                  Ad-hoc dev-nais manifests and benchmark Dockerfile
```

## Identity and registration

### Workload identity

STS accepts workload assertions from configured client authentication issuers.
In `workload` mode, STS identifies a client by the assertion's issuer,
namespace, and service account name (not by a caller-supplied `client_id`). In
`impersonation` mode, an authorized principal supplies the target `client_id`
they are acting as.

Registered client IDs have the form `<environment>:<namespace>:<name>`.

### Policy ownership

Targets own their authorization policies. Each policy declares whether any
client is allowed (`allow_all`), which specific consumers may request tokens
for the target and with what `roles`, and which principals may impersonate the
client (`allowed_impersonators`).

Consumer entries specify only `namespace` and `name` (no environment), so STS
expands them across all configured environments. A registrator can manage
clients only in the environment tied to its configured issuer and subject.

### Registration flow

```mermaid
sequenceDiagram
  participant R as Registrator
  participant S as STS
  participant D as PostgreSQL
  R->>S: POST /v1/registration/client (Bearer token + signed statement)
  S->>S: Authenticate registrator bearer token
  S->>R: GET /jwks (cached, via registratorJwksUri)
  R-->>S: Public signing key
  S->>S: Verify software statement signature
  S->>D: Upsert client and replace policies in one transaction
  D-->>S: Committed
  S-->>R: client_id, software_statement, changed
```

See [Client registration](registration.md) for the full API contract.

### Registrator JWKS

When `sts-operator` starts, it generates an in-memory signing key pair and
publishes the public key at `/jwks`. On each registration, the operator signs
the software statement with its private key, and `sts-authserver` verifies that
signature against the public key fetched from the environment's configured
`registratorJwksUri` (in addition to validating the operator's bearer token).
Because the signing key is process-local, `sts-operator` runs as a single
replica with `Recreate` updates so `/jwks` always matches the pod signing
statements.

## Token issuance

Token exchange authenticates the calling client, verifies the subject token
(from a configured Kubernetes issuer, an external issuer, or a prior STS
exchange), checks the target's policy, and mints a short-lived JWT with the
original subject preserved and the caller appended to `urn:nais:call_chain`.

```mermaid
sequenceDiagram
  participant C as Consumer client
  participant S as STS
  participant P as Client store
  participant K as Key store
  participant T as Target
  C->>S: POST /token (client assertion, subject token, target audience)
  S->>S: Verify assertion and resolve caller
  S->>P: Look up registered consumer
  S->>S: Verify subject token
  S->>P: Check target's authorization policy for consumer
  P-->>S: Roles
  S->>K: Get current signing key
  S->>S: Sign access token for target
  S-->>C: Access token
  C->>T: Present access token
  T->>T: Validate signature, audience, and caller claims
```

See [Client usage](usage.md) for request parameters, claims, and validation rules.

## PostgreSQL and snapshots

Because token requests vastly outnumber registration writes, each authserver
replica caches all clients and policies in an in-memory snapshot:

```mermaid
sequenceDiagram
  participant R as Registrator
  participant S as STS handling write
  participant D as PostgreSQL
  participant O as Each STS replica
  R->>S: Replace client registration
  S->>D: Commit client and policy changes
  D-->>O: LISTEN/NOTIFY change event
  O->>D: Reload clients and policies
  D-->>O: Consistent snapshot
  O->>O: Swap local snapshot atomically
```

Snapshots refresh on PostgreSQL notifications, listener reconnects, a 1-minute
fallback timer, and cache misses that exist in PostgreSQL. Failed refreshes keep
the previous snapshot active. Registration writes return immediately without
waiting for replicas to refresh, so brief staleness on updates/deletes is
expected. See [ADR 0001](adr/0001-cache-client-registrations-in-snapshots.md)
for the rationale and limits.

## Signing keys

On first startup, STS generates a shared set of three signing keys in PostgreSQL
(default `ES256`), encrypted at rest with XChaCha20-Poly1305. Every replica
serves all three public keys at `/jwks` and signs with the `current` key:

```mermaid
flowchart LR
  N[Next: published] --> C[Current: signs and is published]
  C --> P[Previous: published]
  P --> X[Removed at next rotation]
```

Publishing `next` before signing with it and retaining `previous` for live
tokens allows zero-downtime rotation. A PostgreSQL advisory lock ensures only
one replica rotates the shared key set when `current` expires. When you change
`signingAlg`, new keys use the new algorithm from the next rotation (signing
with it from the second rotation, old keys gone after the third).

See [Signing-key encryption](configuration.md#signing-key-encryption) for key
management and recovery.

## Startup and listeners

At startup, STS loads `config.yaml`, connects to PostgreSQL, runs serialized
database migrations, loads its initial snapshots, and discovers configured OIDC
issuers before serving traffic.

- **Public listener (`bindAddress`, default `:8080`):** discovery, `/jwks`,
  `/token`, and `/v1/registration/client`.
- **Internal listener (`internalBindAddress`, default `:8081`):** `/healthz`
  (liveness), `/readyz` (PostgreSQL connectivity), and `/metrics` (Prometheus).
