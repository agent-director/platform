# postgres-operator-rbac

Installs the ServiceAccount and least-privilege RBAC for the upstream Zalando `postgres-operator` release. The upstream chart runs with `rbac.create: false`, `serviceAccount.create: false`, and `configGeneral.enable_crd_registration: false` so its controller receives write permissions only in the watched namespace and strictly read-only cluster permissions.

## Values

| Key | Default | Description |
| --- | --- | --- |
| `watchedNamespace` | `platform` | DNS-label namespace where the operator manages PostgreSQL clusters and supporting resources. Validated by both `values.schema.json` and the template. |

No additional keys are accepted (`additionalProperties: false`).

## Resources Created

- `ServiceAccount/platform-postgres-operator` in `.Release.Namespace`.
- `ClusterRole/platform-postgres-pod`: pod-level permissions referenced by `podServiceAccount.name` in `charts/postgres-operator-values.yaml`. No `ClusterRoleBinding` is created for it; the operator binds it with a namespaced `RoleBinding` inside the watched namespace.
- `ClusterRole/platform-postgres-operator-cluster` and `ClusterRoleBinding/platform-postgres-operator-cluster`: read-only cluster access (`get` on `customresourcedefinitions` and `namespaces`, `get`/`list` on `persistentvolumes`, `get`/`list`/`watch` on `nodes`).
- `Role/platform-postgres-operator` and `RoleBinding/platform-postgres-operator` in `watchedNamespace`: explicit, wildcard-free permissions needed to reconcile PostgreSQL clusters, secrets, PVCs, pods, `pods/exec`, services, StatefulSets, Deployments, CronJobs, PDBs, ServiceAccounts, and RoleBindings. Includes read-only `operatorconfigurations` when `.Release.Namespace` equals `watchedNamespace`.
- When `.Release.Namespace` differs from `watchedNamespace`, `Role/platform-postgres-operator-config` and `RoleBinding/platform-postgres-operator-config` in `.Release.Namespace` grant read-only access to `operatorconfigurations` and `configmaps`, plus event recording.

## CRD Management

The operator does not create or update CRDs at runtime. Before every operator upgrade, `tools/scripts/deploy.sh` renders the chart CRDs with `helm show crds postgres-operator --repo https://opensource.zalando.com/postgres-operator/charts/postgres-operator --version "$POSTGRES_OPERATOR_VERSION"` and applies them server-side with `kubectl apply --server-side --force-conflicts -f -`.
