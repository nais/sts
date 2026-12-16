# nais-sts

Nais Security Token Service (STS) is an OAuth 2.1 authorization server made primarily for use in Kubernetes environments.

Instead of handing workloads static credentials or broad tokens, STS exchanges a
workload's identity token or an incoming subject token for a short-lived access
token scoped to a single target audience. Targets declare who may call them and
with what roles, and every issued token records the calling workload and
exchange chain.

## What it does

- **Token exchange ([RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693)):**
  Exchange a workload's identity token (such as a Kubernetes service account
  token), a token from a configured external identity provider, or a previous
  STS token for a new token targeting one downstream service.
- **Explicit authorization policies:** Targets own their policies (submitted
  through a trusted registrator such as `sts-operator`), naming which clients
  can request tokens for them and which `urn:nais:roles` claims those tokens
  carry.
- **Call-chain auditing & impersonation:** Issued tokens track callers in
  `client_id` and `urn:nais:call_chain`, preserve the original issuer in
  `urn:nais:idp` / `urn:nais:idp_alias`, and support opt-in, auditable
  impersonation.

## How it works

```text
          Workload identity issuer (e.g. Kubernetes API server)
                    /                      \
  issues identity token                issues identity token
                ▼                            ▼
   Registrator (e.g. sts-operator)         Client
                │                            │
  registers clients & policies        exchanges token
                │                   with identity token
                └──────────► STS ◄───────────┘
                             │
                         issues token
                             ▼
                           Client ── presents token ──► Target
```

STS itself is not tied to Kubernetes: it accepts any configured OIDC workload
issuer (with configurable claim mappings) and any trusted registrator. On
Kubernetes, `sts-operator` acts as the registrator, and a target workload
declares who can call it with an `OAuthClient`:

```yaml
apiVersion: nais.io/v1
kind: OAuthClient
metadata:
  name: target-app
  namespace: my-team
spec:
  configMapName: sts-target-app
  authorizationPolicy:
    namespaces:
      - name: caller-team
        clients:
          - name: caller-app
            roles: [reader]
```

`sts-operator` registers the client and policy with STS and writes the client's
discovery settings to the `sts-target-app` ConfigMap. When `caller-app` wants to
call `target-app`, it authenticates to STS with its projected Kubernetes service
account token and receives a short-lived JWT with `aud: ["<env>:my-team:target-app"]`
and `urn:nais:roles: ["reader"]`.

## Try it locally

Install [mise](https://mise.jdx.dev/) and start Docker, then run the full local
stack (k3d, PostgreSQL, `sts-authserver`, and `sts-operator`) from the
repository root:

```shell
mise run dev
```

Once the sample clients are registered, try the three main token exchange flows:

```shell
# Exchange a workload's own Kubernetes service account token
mise run dev:token

# Exchange a subject token from a mock external identity provider
mise run dev:token --exchange

# Exchange a subject token while impersonating a workload
mise run dev:token --impersonate person1
```

For IntelliJ, run `mise run dev:setup` once, then launch the **STS Local** run
configuration. To run only the authserver against mock services without k3d, see
[sts-authserver](sts-authserver/README.md).

Run `mise tasks --all` to see all available tasks.

## Repository layout

| Path | Description |
|------|-------------|
| [`sts-authserver/`](sts-authserver/README.md) | OAuth 2.1 authorization server (`sts-authserver` and `sts-authserver/api` Go modules) |
| [`sts-operator/`](sts-operator/README.md) | Kubernetes operator for `OAuthClient` and `OAuthImpersonation` resources |
| [`charts/sts-authserver/`](charts/sts-authserver/README.md) | Helm chart for deploying the authserver (and optional CNPG PostgreSQL) |
| [`charts/sts-operator/`](charts/sts-operator/README.md) | Helm chart for deploying the operator and its [CRDs](charts/sts-operator-crds/README.md) |
| [`docs/`](docs/architecture.md) | Architecture, API guides, configuration, and benchmarks |

## Documentation

- [Architecture](docs/architecture.md): components, request flows, caching snapshots, and signing key rotation
- [Client usage](docs/usage.md): token exchange requests, JWT claims, chained exchanges, and validation rules
- [Client registration](docs/registration.md): registration API and signed software statements
- [Configuration](docs/configuration.md): authserver `config.yaml` reference, authentication modes, and signing-key encryption
- [Benchmarks](docs/benchmarks.md): local, remote, and in-cluster benchmarks and observability
- [Branch deployments](docs/deployment.md): deploying test branches to `dev-nais`
