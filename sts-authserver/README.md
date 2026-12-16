# sts-authserver

The Nais STS OAuth 2.1 authorization server. It authenticates Kubernetes
workloads and impersonators, verifies subject tokens, enforces target
authorization policies, and signs short-lived access tokens backed by
PostgreSQL.

## Modules

`sts-authserver` contains two Go modules:

- `sts-authserver` (`github.com/nais/sts`) — the server binary, OAuth handlers,
  PostgreSQL store, snapshot cache, and local dev tools.
- `sts-authserver/api` (`github.com/nais/sts/api`) — shared registration and
  discovery types plus the registration client used by `sts-operator`.

Because `api/` is a separate module linked via `replace`, root `go test ./...`
does not cover it; use the `mise` tasks below to run checks across both.

## Local development

### Standalone with mock services

From the repository root (with Docker running):

```shell
mise run sts-authserver:dev
```

This starts PostgreSQL and a mock OAuth server in Docker, seeds fixture clients
and policies, and runs the authserver with `sts-authserver/config.yaml` (copied
from `config.example.yaml` if absent). Pass `--k3d` to run only the authserver
against the local k3d environment instead.

Endpoints:

- `http://localhost:8080/.well-known/oauth-authorization-server`
- `http://localhost:8081/healthz`
- `http://localhost:8081/readyz`
- `http://localhost:8081/metrics`

Try token exchange against the standalone setup:

```shell
mise run sts-authserver:dev:token                        # workload's own token
mise run sts-authserver:dev:token --exchange             # mock external subject token
mise run sts-authserver:dev:token --impersonate person1  # impersonation
```

Start local Grafana and Prometheus for metrics inspection with
`mise run sts-authserver:observability` (see [Benchmarks](../docs/benchmarks.md)
for load generation).

## Common tasks

Run from the repository root (or omit the `sts-authserver:` prefix inside
`sts-authserver/`):

```shell
mise run sts-authserver:test      # unit and integration tests
mise run sts-authserver:check     # lint, gosec, govulncheck, sqlc, helm-render
mise run sts-authserver:generate  # regenerate sqlc code
mise run sts-authserver:fmt       # format Go and SQL
```

## Documentation

- [Architecture](../docs/architecture.md)
- [Configuration](../docs/configuration.md)
- [Client usage](../docs/usage.md)
- [Client registration](../docs/registration.md)
- [Helm chart](../charts/sts-authserver/README.md)
