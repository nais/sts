# sts-operator-crds

Defines the `OAuthClient` (`oauthclients.nais.io`) and `OAuthImpersonation`
(`oauthimpersonations.nais.io`) CRDs (see the
[operator README](../../sts-operator/README.md#custom-resources) for examples).
Packaged as a local `file://` dependency of
[charts/sts-operator](../sts-operator/README.md) with no configurable values.

## Install and upgrade

Install and upgrade through the [operator chart](../sts-operator/README.md). Do
not install this chart standalone alongside it, and install only one operator
release per cluster.

Because the CRDs live in `templates/` rather than `crds/`, Helm applies schema
updates on every chart upgrade. Keep schema changes compatible with existing
stored objects; Helm updates the CRD schema but does not migrate stored
resources, and rolling back a schema after newer objects are stored can be
unsafe.

## Generation

The Go types in `sts-operator/api/nais.io/v1/` (`oauthclient_types.go` and
`oauthimpersonation_types.go`) are the source of truth. Regenerate after edits:

```shell
mise run sts-operator:generate
```

This updates deepcopy methods, copies the generated CRDs into `templates/` with
`helm.sh/resource-policy: keep`, and rebuilds the operator chart's dependency
bundle. Do not edit `templates/` by hand.

## Retention

The `helm.sh/resource-policy: keep` annotation prevents Helm from deleting the
CRDs on uninstall, leaving them behind if you remove the release.

**Deleting a CRD directly in Kubernetes deletes every `OAuthClient` or
`OAuthImpersonation` in the cluster.** The Helm annotation does not protect
against direct `kubectl delete crd`.
