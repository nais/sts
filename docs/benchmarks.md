# Benchmarks

`sts-authserver` includes Go benchmarks and an HTML report generator covering
token exchange latency, allocations, database queries, and Prometheus metrics.

## Local benchmark

Run the Go benchmarks directly:

```shell
mise -C sts-authserver run test:benchmark
```

Or generate an HTML report (starts PostgreSQL and a mock issuer, warms caches,
runs timed token exchanges, and writes raw output + Prometheus snapshots to
`sts-authserver/benchmark-report/`):

```shell
mise -C sts-authserver run test:benchmark-report
open sts-authserver/benchmark-report/index.html
```

Set `STS_BENCHMARK_REPORT_DIR` to write to another directory (relative paths
resolve from `sts-authserver/`).

## Remote benchmark (via ingress)

Select the target Kubernetes context, keep the HPA fixed at two ready replicas
for comparable numbers, and run:

```shell
mise -C sts-authserver run test:benchmark-remote \
  --sts-url https://sts.dev.dev-nais.cloud.nais.io \
  --namespace nais-system \
  --deployment sts \
  --client-namespace basseng \
  --service-account workload1 \
  --target env1:basseng:workload2 \
  --benchtime 10s
open sts-authserver/benchmark-report/remote/index.html
```

- Uses a projected service account token for the given namespace/service account
  (both client and target policy must already exist).
- Automatically port-forwards each STS pod's metrics port (starting at `18081`;
  override with `--metrics-port`) to capture before/after Prometheus deltas.
- Requires RBAC to read pods/Deployments, create service-account tokens, and
  port-forward. Keep the total run shorter than the 1-hour token lifetime.
- Timings include network, ingress, and STS processing; Go allocation numbers
  reflect the benchmark client, not the server.

## In-cluster benchmark (Kubernetes Job)

To bypass the external network and measure cluster-internal latency, run the
benchmark client as a Kubernetes Job.

1. Build and publish the `linux/amd64` benchmark image via GitHub Actions:

   ```shell
   gh workflow run authserver-benchmark-image.yaml --ref main
   ```

   Or build and push locally from the repository root:

   ```shell
   docker build --platform linux/amd64 -f hack/benchmark.Dockerfile -t <registry>/sts-benchmark:<tag> sts-authserver
   docker push <registry>/sts-benchmark:<tag>
   ```

2. Run the Job (defaults to `http://sts.nais-system.svc`, client
   `basseng/workload1`, target `env1:basseng:workload2`):

   ```shell
   mise -C sts-authserver run test:benchmark-cluster --image <registry>/sts-benchmark:<tag>
   ```

   To measure ingress from inside the cluster, pass `--sts-url`:

   ```shell
   STS_BENCHMARK_REPORT_DIR=benchmark-report/cluster-ingress \
     mise -C sts-authserver run test:benchmark-cluster --image <registry>/sts-benchmark:<tag> \
     --sts-url https://sts.dev.dev-nais.cloud.nais.io
   ```

   - Requires Job create/read/delete and pod log permissions in addition to the
     remote benchmark permissions.
   - Job pods are labeled `app=sts-benchmark` (ensure NetworkPolicies allow DNS
     and egress to STS port 8080, or TCP 443 for ingress). Finished Jobs are
     cleaned up on exit (and TTL-deleted after 10 minutes).
   - Output goes to `sts-authserver/benchmark-report/cluster/`.

## Reading the report

- **Go timings** measure timed `/token` requests only (JWT verification, client
  and policy lookups, signing) — setup and warm-up are excluded.
- **Prometheus metrics** (HTTP durations, token-step durations, SQL queries,
  pool gauges) are process-level context: local runs include setup/warm-up, and
  remote/cluster deltas include warm-up and any concurrent traffic. p95 values
  are computed from histogram bucket bounds.

## Local observability and load generation

With `mise run sts-authserver:dev` running, start local
[Grafana](http://localhost:3000/d/sts-local-performance) and
[Prometheus](http://localhost:9090):

```shell
mise run sts-authserver:observability
```

Generate continuous token-exchange traffic against the standalone mock setup
(default 100 RPS, 8 workers):

```shell
mise -C sts-authserver run dev:traffic
mise -C sts-authserver run dev:traffic --rate 500 --workers 16 --duration 5m
```
