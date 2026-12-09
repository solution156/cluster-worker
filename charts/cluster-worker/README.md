# cluster-worker packaging

This repository builds the separate worker binary and its leaf Helm chart. The
Control Plane API is deployed separately. The pinned Control Plane module in
`go.mod` supplies `workercontract`; build with `GOWORK=off`. A pseudo-version
and cached checksums are not release provenance: approve the upstream commit,
module source and builder image before publishing.

## Build

From this repository, supply an approved **digest-pinned** Go builder image
containing a CA bundle and an approved Go module proxy. Do not pass credentials
in build arguments. For example, replace the placeholders with your approved
references:

```sh
docker build --build-arg GO_IMAGE="$APPROVED_GO_IMAGE" \
  --build-arg GOPROXY="$APPROVED_GO_PROXY" -t cluster-worker:local .
```

The builder must satisfy the Go version in `go.mod`. The runtime is `scratch`,
uses UID/GID 65532, and contains the worker and CA bundle. An offline build
requires the complete module cache for the worker's build graph in the builder;
`GOPROXY=off` alone does not populate it. No adjacent Control Plane checkout or
`go.work` is used.

## Chart configuration

Set `image` to a digest-pinned worker image, `clusterId` to the worker cluster
UUID, `namespaces` to the allowed tenant namespaces, and `dbSecret` to an
existing Secret **in the release namespace**. The Secret must provide the `dsn` key. The PostgreSQL URL must
use verified TLS (`sslmode=verify-full`); if it references a private CA file
such as `/run/db/ca.crt`, the Secret must also provide that key. The API and
worker must use distinct DB Secret references and credentials. No
Secret object or credentials are supplied by this chart. `imagePullSecret` is
an optional reference in the release namespace. `kubeURL` defaults to the
in-cluster HTTPS API endpoint; `resources` controls requests and limits.

For every listed tenant namespace the chart emits a Role with only `get` and
`create` for `apps.kubeblocks.io` Clusters, plus a RoleBinding for the worker
ServiceAccount in the release namespace. The worker is a one-replica Deployment
with Recreate strategy and a projected Kubernetes token. It is not a general
claim that all tenant isolation is enforced by this chart.

## Composition gate

`tools/check_composition.py` requires Python 3 and PyYAML. Run it on the exact
rendered manifests **before** applying the composition. For example:

```sh
python3 tools/check_composition.py --profile postgresql-pilot \
  --release-namespace dbaas-system runtime.yaml addon.yaml api.yaml worker.yaml
```

The checker rejects duplicate object identities, more than one recognized
worker workload, a worker with multiple replicas, a missing API or worker in
`postgresql-pilot`, and a pilot sharing image or DB Secret references. It also
supports `legacy` and `runtime-only`. Its worker identification uses the
worker command or its configuration environment. It checks rendered inputs,
not live cluster state, arbitrary unknown writer implementations, Secret
contents or Argo ownership. **Leaf Helm charts cannot enforce cross-release
exclusivity by themselves.** The future umbrella/release pipeline must invoke an
appropriate gate and check live ownership before cutover; bypassing this script
leaves the two-writer configuration unprotected.
