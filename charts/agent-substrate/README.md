# Agent substrate chart

This chart packages the upstream `v1.0.1` Agent Substrate (`agent-substrate/substrate`)
control-plane workloads (`ateapi` with its `objectstore-plugin` native sidecar, and
`atecontroller`) and version-coupled `ate.dev/v1` CRDs.

**A plain `helm install` of this chart installs no image policy**, so nothing checks the images of its pods. `make deploy` installs [charts/image-policy](../image-policy/README.md) first; it is for kind clusters and approves tags. No command approves the images of a release by digest yet.

## Versions and image tags

`version` and `appVersion` in `Chart.yaml` are the platform release version, as in every chart of this repository. They are not the upstream version. The upstream version is recorded in the chart annotation `agent-director.io/upstream-version` (`1.0.1`) and in the OCI label `io.agent-director.upstream-version` of the images (`v1.0.1`). `AGENT_SUBSTRATE_VERSION` in `images/agent-substrate/Dockerfile` is its single source, and `tools/scripts/update-crds.py` writes the annotation.

An image tag resolves in this order: the component's `image.tag`, then `global.image.tag`, then `.Chart.AppVersion`. Both tags default to empty, so the images are the ones of the release that the chart belongs to. The release also tags the three substrate images (`ateapi`, `atecontroller` and `objectstore-plugin`) `<upstream>-platform.X.Y.Z`, for example `1.0.1-platform.0.0.1`.

Install the chart from a checkout of a `vX.Y.Z` tag. A chart checked out from `main` needs an explicit tag, for example `--set global.image.tag=<tag>`, because the tag that `appVersion` names may not exist. `deploy.sh` passes `global.image.tag` for this reason.

## Upgrading from `v0.4.0`

Upgrading an existing `v0.4.0` installation requires a clean uninstall, CRD removal, database reset, and reinstall:
`v1.0.1` removes `v1alpha1` from the served CRD versions (`ate.dev/v1` only) and
replaces the `ateapi` TLS, `apiconfig.textproto`, `auth.yaml`, and `objectstore-plugin`
sidecar contracts.

Because Helm neither deletes CRDs on uninstall nor upgrades existing CRDs, uninstall the
release, delete the existing `ate.dev` CRDs, and reset the `agent_substrate` PostgreSQL
database before installing `v1.0.1` (chart validation also runs a `lookup` fail-fast
guard that rejects any existing `ate.dev` CRD not serving `v1`):

```sh
kubectl delete crd csidriverconfigs.ate.dev sandboxconfigs.ate.dev workerpools.ate.dev
```

## Service, `objectstore-plugin` sidecar, and TLS contract

The API Deployment and Service use `<fullname>-ateapi`. `ateapi.service.port`
drives the gRPC listener, declared container port, Service target, controller connection,
and NetworkPolicies. `fullnameOverride`, release, and namespace changes are reflected
in certificate SANs and the controller's `--ateapi-server-name`.

`ateapi` runs `objectstore-plugin` as a Kubernetes native sidecar (`initContainer` with
`restartPolicy: Always`) communicating over a shared memory-backed Unix domain socket
volume (`objectstorePlugin.socketVolume`). S3 credentials (`rustfs.secretName`) are
injected via environment variables only into `objectstore-plugin`, keeping them isolated
from `ateapi`.

`ateapi` renders `apiconfig.textproto` (`--config-file=/etc/ateapi/apiconfig.textproto`)
for `ateapi.logging.level`, passes `ateapi.snapshotLocation`,
`ateapi.authz.bootstrapOwners`, `ateapi.actorJwtIssuer`, and `ateapi.spiffe.*` as CLI
flags, and mounts strict `auth.yaml` (omitting removed `actorIdentityJWTProvider`)
alongside the TLS bundle. Note that `ateapi.spiffe.trustDomain` applies to the 4
explicit SPIFFE ID flags (`controllerId`, `apiServerSidecarId`, `egressGatewayIds`,
`ingressRouterId`), while upstream `v1.0.1` pins `atelet` to `cluster.local`.

For local self-signed mode, the chart generates/reuses `<fullname>-tls` (or
`tls.secretName`) with an Ed25519/PKCS#8 `PRIVATE KEY` followed by the leaf and CA
certificates (`bundle.pem`). Pod-template checksum annotations (`checksum/config` and
`checksum/tls`) roll `ateapi` and `atecontroller` when chart-managed TLS material
changes or when a `tls.existingBundleSecret` Secret visible to Helm `lookup` changes;
`podAnnotations` must not override the reserved `checksum/config`, `checksum/tls`,
`checksum/rustfs` or `checksum/database` keys, and `ateapi` passes `--pod-identity-ca-certs=/etc/tls/ca.crt`.

Under chart-managed TLS, SPIFFE URI SANs are absent, so `atecontroller` logs a
`ListWorkers` retry warning about every 30s and does not sync `WorkerPool`s. Real
controller↔API sync and worker Pods need `pod-certificate-controller` on Kubernetes
1.37+ or an external SPIFFE bundle via `tls.existingBundleSecret`.

## `ClusterTrustBundle` prerequisite

`atecontroller` needs `certificates.k8s.io` to serve `clustertrustbundles` (`v1` on
Kubernetes 1.37+, or `v1beta1` with the feature gate and runtime-config on 1.33–1.36).
Verify cluster support before deploying `atecontroller`:

```sh
oc api-resources --api-group=certificates.k8s.io
oc get --raw /apis/certificates.k8s.io/v1 | jq -r '.resources[].name'
oc get --raw /apis/certificates.k8s.io/v1beta1 | jq -r '.resources[].name'
oc get clustertrustbundles
```

Default OpenShift 4.21/4.22/5.0 clusters do not serve `clustertrustbundles`; real
`atecontroller` Pod execution requires an OpenShift build on Kubernetes 1.37+. Do not
enable `CustomNoUpgrade` feature-gate overrides on a production or long-lived
cluster just to force `v1beta1` `ClusterTrustBundle` APIs.

## Database, connection budget, and network boundaries

`charts/agent-substrate/values.schema.json` strictly validates all chart inputs, types,
port bounds, and DNS labels before rendering. `database.host`, `port`, `name`, `user`,
`credentialSecret`, `trustConfigMap`, and `trustKey` are explicit inputs. Defaults use
the `agent_substrate` role and database. `database.trustKey` and `rustfs.trustKey` name
the CA's key in their trust ConfigMap. Empty, the default, means `ca.crt`, or
`service-ca.crt` with `global.tls.useOcpServingCert`, the key that the OpenShift service
CA fills. Connections verify the server against
`/etc/db-trust/ca.crt` with `sslmode=verify-full` and pass `--postgres-read-write-connection-string`,
`--postgres-owner-connection-string`, `--postgres-read-write-role`, and
`--postgres-owner-role`. The URI excludes its password; `pgx` reads the Secret-backed
`PGPASSWORD` environment variable directly.

`ateapi` reads the database credential only at start. The `checksum/database` annotation
restarts it on the first `helm upgrade` after its copy in this namespace changed, so refresh
the copy before the upgrade, as `deploy.sh` does. The first upgrade to a chart version with this annotation restarts `ateapi` once. A render without cluster access omits the
annotation: restart `ateapi` yourself there.

Helm keeps a Namespace that a changed `workloadNamespace` replaces
(`helm.sh/resource-policy: keep`), also after `helm uninstall`; delete it yourself. Helm reads
the annotation from the live Namespace, so upgrade once with the old name before changing it.

`ateapi.postgres.poolMaxConns` (default `8`, minimum `4`) caps `ateapi`'s shared
read/write pool (also used by embedded OpenFGA). `ateapi` holds `poolMaxConns + 6`
fixed connections (owner 2 + watch 3 + probe 1) against Spilo's `max_connections`.

## RustFS key and CA

`objectstore-plugin` reads the RustFS key (`rustfs.secretName`) and CA
(`rustfs.trustConfigMap`) only at start. Both are copies of the platform release's
objects. The `checksum/rustfs` annotation restarts `ateapi` on the first `helm upgrade`
after a copy changed, so refresh the copies before the upgrade; `deploy.sh` does both.
A render without cluster access (`helm template`, or a GitOps tool that uses it) cannot
see the copies and omits the annotation: restart `ateapi` yourself there.

## Snapshot bucket and admission policy

- **Snapshot bucket parity:** `ateapi.snapshotLocation` (`s3://substrate-snapshots` by
  default) must reference the same bucket configured in `charts/platform`
  `rustfs.snapshotBucket`.
- **Validation policy:** `admissionPolicy.enabled` (`true` by default) installs an
  `admissionregistration.k8s.io/v1` `ValidatingAdmissionPolicy` and binding on
  `ate.dev/v1` `SandboxConfig` resources; set `admissionPolicy.enabled=false` to
  disable it.

## Observability (`otel.egress`)

`otel.metricsExporter` (`prometheus`), `otel.tracesExporter` (`none`), and
`otel.otlpEndpoint` configure telemetry export. Because the chart enforces default-deny
network policies, chart validation fails fast at render/install time unless
`otel.egress.namespace` (in-cluster collectors only) is set whenever `otel.otlpEndpoint`
or an OTLP exporter is configured (with `otel.egress.port`, default `4317`).

## OpenShift 4.22 SNO portability

- Set `podSecurityContext.runAsUser`, `runAsGroup`, and `fsGroup` to `null` for
  OpenShift `restricted-v2` SCC compatibility.
- `networkPolicy.dnsEgress` includes both `kube-system:53` and `openshift-dns:5353`.
- When using `tls.existingBundleSecret`, supply a preassembled Secret containing
  `bundle.pem`, `ca.crt`, `auth.yaml`, and `empty.json` (and do not collide with
  `global.tls.useOcpServingCert` serving-cert Secret names).

## Health probes

- `ateapi` uses plain HTTP `/healthz` and `/readyz` probes on its dedicated `:9091`
  health listener (not exposed on the gRPC `Service`).
- `objectstore-plugin` is probed as a native sidecar (`initContainer` with
  `restartPolicy: Always`).
- `atecontroller` exposes its controller-runtime `/metrics` HTTP listener on port
  `8080` (`metrics`), which is probed directly without KubeLinter or Checkov probe
  exemptions.
