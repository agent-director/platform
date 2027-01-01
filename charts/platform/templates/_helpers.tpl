{{/*
Expand the name of the chart.
*/}}
{{- define "platform.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "platform.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := include "platform.name" . }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/* Shared naming/port/DNS contracts. Component ports own both listeners and Services. */}}
{{- define "platform.resourceName" -}}
{{- $component := ternary "unified-api" .component (eq .component "unifiedApi") -}}
{{- printf "%s-%s" (include "platform.fullname" .root | trunc (sub 62 (len $component) | int) | trimSuffix "-") $component -}}
{{- end -}}
{{- define "platform.serviceName" -}}
{{- include "platform.resourceName" . -}}
{{- end -}}
{{- define "platform.serviceDNS" -}}
{{- printf "%s.%s.svc.cluster.local" (include "platform.serviceName" .) .root.Release.Namespace -}}
{{- end -}}
{{- define "platform.port" -}}
{{- index .root.Values .component "service" "port" | int -}}
{{- end -}}
{{- define "platform.httpURL" -}}
{{- printf "http://%s:%s" (include "platform.serviceDNS" .) (include "platform.port" .) -}}
{{- end -}}
{{- define "platform.selectorLabels" -}}
app: {{ .component }}
app.kubernetes.io/instance: {{ .root.Release.Name | quote }}
{{- end -}}
{{- define "platform.databaseName" -}}
{{- printf "%s-db" (.Release.Name | trunc 60 | trimSuffix "-") -}}
{{- end -}}
{{- define "platform.databaseDNS" -}}
{{- printf "%s.%s.svc.cluster.local" (include "platform.databaseName" .) .Release.Namespace -}}
{{- end -}}
{{- define "platform.databaseCredential" -}}
{{- printf "%s.%s.credentials.postgresql.acid.zalan.do" (.user | replace "_" "-") (include "platform.databaseName" .root) -}}
{{- end -}}
{{/* Credential Secret names for the flagless app, worker and probe roles. Arg: root context. */}}
{{- define "platform.databaseAppCredential" -}}
{{- include "platform.databaseCredential" (dict "root" . "user" .Values.database.appUser) -}}
{{- end -}}
{{- define "platform.databaseWorkerCredential" -}}
{{- include "platform.databaseCredential" (dict "root" . "user" .Values.database.workerUser) -}}
{{- end -}}
{{- define "platform.databaseProbeCredential" -}}
{{- include "platform.databaseCredential" (dict "root" . "user" .Values.database.probeUser) -}}
{{- end -}}
{{/* Secret holding the backup writer's PutObject-only RustFS key. Arg: root context. */}}
{{- define "platform.dbBackupWriterSecret" -}}
{{- include "platform.resourceName" (dict "root" . "component" "db-backup-writer") -}}
{{- end -}}
{{- define "platform.rustfsTLSSecret" -}}
{{- include "platform.resourceName" (dict "root" . "component" "rustfs-tls") -}}
{{- end -}}
{{/*
The RustFS root key and, without the OpenShift service CA, its certificate: the values of the existing Secrets, or new
ones. Resolved once per render and cached in the root context that Helm shares across this chart's templates, because
the Secrets, the trust ConfigMap and the rollout checksum must all see the same generated values. Returns JSON.
Arg: root context.
*/}}
{{- define "platform.rustfsSecretData" -}}
{{- if not (hasKey . "_platformRustfsSecretData") -}}
{{- $data := dict "accessKey" (.Values.rustfs.accessKey | default "rustfsadmin") "secretKey" (.Values.rustfs.secretKey | default (randAlphaNum 32)) -}}
{{- $auth := lookup "v1" "Secret" .Release.Namespace (include "platform.resourceName" (dict "root" . "component" "rustfs-auth")) -}}
{{- if $auth -}}
{{- $_ := set $data "accessKey" (index $auth.data "accessKey" | b64dec) -}}
{{- $_ := set $data "secretKey" (index $auth.data "secretKey" | b64dec) -}}
{{- end -}}
{{- if not .Values.global.tls.useOcpServingCert -}}
{{- $tls := lookup "v1" "Secret" .Release.Namespace (include "platform.rustfsTLSSecret" .) -}}
{{- if $tls -}}
{{- $_ := set $data "caCert" (index $tls.data "ca.crt" | b64dec) -}}
{{- $_ := set $data "tlsCert" (index $tls.data "tls.crt" | b64dec) -}}
{{- $_ := set $data "tlsKey" (index $tls.data "tls.key" | b64dec) -}}
{{- else -}}
{{- $service := include "platform.serviceName" (dict "root" . "component" "rustfs") -}}
{{- $ca := genCA (printf "%s-ca" $service) 3650 -}}
{{- $cert := genSignedCert $service nil (list $service (printf "%s.%s" $service .Release.Namespace) (printf "%s.%s.svc" $service .Release.Namespace) (include "platform.serviceDNS" (dict "root" . "component" "rustfs"))) 3650 $ca -}}
{{- $_ := set $data "caCert" $ca.Cert -}}
{{- $_ := set $data "tlsCert" $cert.Cert -}}
{{- $_ := set $data "tlsKey" $cert.Key -}}
{{- end -}}
{{- end -}}
{{- $_ := set . "_platformRustfsSecretData" $data -}}
{{- end -}}
{{- get . "_platformRustfsSecretData" | toJson -}}
{{- end -}}
{{/*
Rollout checksum of those values. Anyone who may read the Deployment sees it, so the root key goes through scrypt
(derivePassword) first: a plain hash would let them test guesses of a weak key quickly. Arg: root context.
*/}}
{{- define "platform.rustfsSecretChecksum" -}}
{{- $data := include "platform.rustfsSecretData" . | fromJson -}}
{{- $slowKey := derivePassword 1 "maximum" $data.secretKey $data.accessKey "rustfs-rollout-checksum" -}}
{{- set $data "secretKey" $slowKey | toJson | sha256sum -}}
{{- end -}}
{{- define "platform.rustfsTrust" -}}
{{- include "platform.resourceName" (dict "root" . "component" "rustfs-trust") -}}
{{- end -}}
{{/* RustFS speaks TLS only. Every client uses this URL with the CA from the trust ConfigMap. Arg: root context. */}}
{{- define "platform.rustfsURL" -}}
{{- printf "https://%s:%s" (include "platform.serviceDNS" (dict "root" . "component" "rustfs")) (include "platform.port" (dict "root" . "component" "rustfs")) -}}
{{- end -}}
{{/* Pod volume carrying the public RustFS CA as ca.crt. Mount it read-only at /etc/rustfs-ca. Arg: root context. */}}
{{- define "platform.rustfsTrustVolume" -}}
- name: rustfs-trust
  configMap:
    name: {{ include "platform.rustfsTrust" . }}
    items:
      - key: {{ include "platform.databaseCAKey" . }}
        path: ca.crt
{{- end -}}
{{- define "platform.databaseTLSSecret" -}}
{{- printf "%s-tls" (include "platform.databaseName" .) -}}
{{- end -}}
{{- define "platform.databaseTrust" -}}
{{- printf "%s-trust" (include "platform.databaseName" .) -}}
{{- end -}}
{{- define "platform.databaseCAKey" -}}
{{- ternary "service-ca.crt" "ca.crt" .Values.global.tls.useOcpServingCert -}}
{{- end -}}
{{- define "platform.temporalSchemaServiceAccount" -}}
{{- include "platform.resourceName" (dict "root" . "component" "temporal-schema") -}}
{{- end -}}
{{- define "platform.temporalName" -}}
{{- default "temporal" .Values.temporal.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- define "platform.temporalFullname" -}}
{{- if .Values.temporal.fullnameOverride -}}
{{- .Values.temporal.fullnameOverride | trunc 45 | trimSuffix "-" -}}
{{- else -}}
{{- /*
A base that already contains the name is reused as is, so a release named "temporal" does not render
"temporal-temporal-*". It is never reused when it equals the UI fullname (a fullnameOverride, or a release
that also contains the chart name), because Temporal and UI "-frontend" objects would then collide.
Otherwise the base is truncated before "-<name>" is appended so the suffix always survives. The result is
at most 45 characters; headless membership Services append -matching-headless (18 chars).
*/ -}}
{{- $maxLength := 45 -}}
{{- $name := include "platform.temporalName" . | trunc 20 | trimSuffix "-" -}}
{{- $base := default .Release.Name .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- if and (contains $name $base) (le (len $base) $maxLength) (ne $base (include "platform.fullname" .)) -}}
{{- $base -}}
{{- else -}}
{{- $baseBudget := sub $maxLength (add 1 (len $name)) | int -}}
{{- printf "%s-%s" ($base | trunc $baseBudget | trimSuffix "-") $name -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- define "platform.temporalService" -}}
{{- if .Values.temporalDev.enabled -}}
{{- include "platform.serviceName" (dict "root" . "component" "temporal-dev") -}}
{{- else -}}
{{- printf "%s-frontend" (include "platform.temporalFullname" .) -}}
{{- end -}}
{{- end -}}
{{- define "platform.temporalPort" -}}
{{- if .Values.temporalDev.enabled -}}{{ .Values.temporalDev.service.port | int }}
{{- else -}}{{ .Values.temporal.server.frontend.service.port | int }}{{- end -}}
{{- end -}}
{{- define "platform.temporalAddress" -}}
{{- printf "%s.%s.svc.cluster.local:%s" (include "platform.temporalService" .) .Release.Namespace (include "platform.temporalPort" .) -}}
{{- end -}}
{{/*
Temporal listener ports are fixed by the server image; only the frontend gRPC port is configurable.
Single source for temporal.yaml, temporal-config.yaml, validation.yaml and the Temporal NetworkPolicies. A port of 0 means the role does not
expose it; probePortName names the container port that the role's TCP probes target. JSON-encoded
because defines return strings: consume with `fromJsonArray` and wrap numbers in `int`.
*/}}
{{- define "platform.temporalRoles" -}}
{{- list
  (dict "name" "frontend" "rpcPort" (include "platform.temporalPort" . | int) "httpPort" 7243 "membershipPort" 6933 "probePortName" "rpc")
  (dict "name" "history" "rpcPort" 7234 "httpPort" 0 "membershipPort" 6934 "probePortName" "rpc")
  (dict "name" "matching" "rpcPort" 7235 "httpPort" 0 "membershipPort" 6935 "probePortName" "rpc")
  (dict "name" "worker" "rpcPort" 0 "httpPort" 0 "membershipPort" 6939 "probePortName" "membership")
  | toJson -}}
{{- end -}}
{{/* Prometheus port of every Temporal server: its listener, container port and Service port. */}}
{{- define "platform.temporalMetricsPort" -}}9090{{- end -}}
{{/* Go profiling port of every Temporal server; it listens on localhost only. */}}
{{- define "platform.temporalPprofPort" -}}7936{{- end -}}
{{/* NetworkPolicy port entries (rpc ports, then membership ports) for Temporal peer traffic. Use: `| trim | nindent N`. */}}
{{- define "platform.temporalPeerPorts" -}}
{{- $roles := include "platform.temporalRoles" . | fromJsonArray -}}
{{- range $roles }}
{{- if gt (int .rpcPort) 0 }}
- protocol: TCP
  port: {{ int .rpcPort }}
{{- end }}
{{- end }}
{{- range $roles }}
- protocol: TCP
  port: {{ int .membershipPort }}
{{- end }}
{{- end -}}
{{/* Name/instance labels selecting every first-party Temporal pod. Arg: root context. */}}
{{- define "platform.temporalSelectorLabels" -}}
app.kubernetes.io/name: {{ include "platform.temporalName" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}
{{/* Label triple shared by every first-party Temporal object and its component selectors. Args: dict "root" $ "component" <string>. */}}
{{- define "platform.temporalLabels" -}}
{{ include "platform.temporalSelectorLabels" .root }}
app.kubernetes.io/component: {{ .component | quote }}
{{- end -}}
{{/*
Body of a NetworkPolicy podSelector for Temporal's servers, but not its Jobs. It uses only labels from the
Deployments' immutable selectors, so it also covers the pods that an upgrade has yet to replace, unless temporal.nameOverride changes.
Arg: root context.
*/}}
{{- define "platform.temporalServerSelector" -}}
{{- $names := list -}}
{{- range $role := include "platform.temporalRoles" . | fromJsonArray -}}
{{- $names = append $names $role.name -}}
{{- end -}}
matchLabels:
  {{- include "platform.temporalSelectorLabels" . | nindent 2 }}
matchExpressions:
  - key: app.kubernetes.io/component
    operator: In
    values: {{ $names | toJson }}
{{- end -}}
{{- define "platform.temporalPodSecurityContext" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
fsGroup: 10001
seccompProfile:
  type: RuntimeDefault
{{- end -}}
{{- define "platform.temporalContainerSecurityContext" -}}
runAsNonRoot: true
readOnlyRootFilesystem: true
allowPrivilegeEscalation: false
capabilities:
  drop: [ALL]
{{- end -}}
{{- define "platform.temporalJobAnnotations" -}}
ignore-check.kube-linter.io/no-readiness-probe: "Schema/namespace setup are finite lifecycle Jobs; successful exit, not serving readiness, gates rollout."
ignore-check.kube-linter.io/no-liveness-probe: "Schema/namespace setup use bounded retries and the Helm timeout; container liveness probes are not meaningful for their completion markers."
{{- end -}}
{{/* db-trust + scratch volumes shared by the Temporal Deployments and Jobs. Arg: root context. */}}
{{- define "platform.temporalDbTrustVolumes" -}}
- name: db-trust
  configMap:
    name: {{ include "platform.databaseTrust" . }}
    items:
      - key: {{ include "platform.databaseCAKey" . }}
        path: ca.crt
- name: scratch
  emptyDir:
    sizeLimit: 1Gi
{{- end -}}
{{/* The one name in the internal certificate. Temporal checks it instead of the pod IP that it dials. */}}
{{- define "platform.temporalInternodeServerName" -}}temporal-internode{{- end -}}
{{/*
Name of the Secret with the internal certificate. It ends in a hash of the revision and the server name, so another revision
is another Secret. A node can hand a new pod an outdated copy of an object that an older pod still uses, but not of one
with a new name.
*/}}
{{- define "platform.temporalInternodeTLSSecret" -}}
{{- $inputs := printf "%d %s" (int .Values.temporal.tls.revision) (include "platform.temporalInternodeServerName" .) -}}
{{- printf "%s-internode-tls-%s" (include "platform.temporalFullname" .) (sha256sum $inputs | trunc 10) -}}
{{- end -}}
{{/* Where the servers mount the internal certificate; temporal-config.yaml names the files. */}}
{{- define "platform.temporalInternodeTLSPath" -}}/etc/temporal/tls/internode{{- end -}}
{{/*
The certificate that Temporal's servers show each other, as server and as client, and the private CA that signed it: the
values of the existing Secret, or new ones if there is none under this name or a key is missing. Resolved once per render
and cached in the root context, because the Secret and the rollout checksum must see the same generated values. The CA's
private key is dropped here, so a new certificate always comes with a new CA. It never uses the OpenShift service CA, which
issues no client certificates and is trusted by the whole cluster. Returns JSON. Arg: root context.
*/}}
{{- define "platform.temporalInternodeTLS" -}}
{{- if not (hasKey . "_platformTemporalInternodeTLS") -}}
{{- $serverName := include "platform.temporalInternodeServerName" . -}}
{{- $data := dict -}}
{{- $secret := lookup "v1" "Secret" .Release.Namespace (include "platform.temporalInternodeTLSSecret" .) -}}
{{- $stored := $secret.data | default dict -}}
{{- if and (get $stored "ca.crt") (get $stored "tls.crt") (get $stored "tls.key") -}}
{{- $_ := set $data "caCert" (get $stored "ca.crt" | b64dec) -}}
{{- $_ := set $data "tlsCert" (get $stored "tls.crt" | b64dec) -}}
{{- $_ := set $data "tlsKey" (get $stored "tls.key" | b64dec) -}}
{{- else -}}
{{- $ca := genCA (printf "%s-internode-ca" (include "platform.temporalFullname" .)) 3650 -}}
{{- $cert := genSignedCert $serverName nil (list $serverName) 3650 $ca -}}
{{- $_ := set $data "caCert" $ca.Cert -}}
{{- $_ := set $data "tlsCert" $cert.Cert -}}
{{- $_ := set $data "tlsKey" $cert.Key -}}
{{- end -}}
{{- $_ := set . "_platformTemporalInternodeTLS" $data -}}
{{- end -}}
{{- get . "_platformTemporalInternodeTLS" | toJson -}}
{{- end -}}
{{/* Rollout checksum of the public certificates; every new key comes with a new certificate. Arg: root context. */}}
{{- define "platform.temporalInternodeTLSChecksum" -}}
{{- $tls := include "platform.temporalInternodeTLS" . | fromJson -}}
{{- printf "%s%s" $tls.caCert $tls.tlsCert | sha256sum -}}
{{- end -}}
{{/*
Accounts whose pods or people may get a token for Temporal. The rule in temporal-token-rule.yaml compares exact names, so
each name comes from here. Arg: root context.
*/}}
{{- define "platform.workersServiceAccount" -}}
{{- include "platform.resourceName" (dict "root" . "component" "workers") -}}
{{- end -}}
{{- define "platform.temporalNamespaceServiceAccount" -}}
{{- printf "%s-namespace" (include "platform.temporalFullname" .) -}}
{{- end -}}
{{- define "platform.temporalOperatorServiceAccount" -}}
{{- printf "%s-operator" (include "platform.temporalFullname" .) -}}
{{- end -}}
{{- define "platform.temporalGuardServiceAccount" -}}
{{- printf "%s-guard" (include "platform.temporalFullname" .) -}}
{{- end -}}
{{/* HTTP probe port of the frontend's token guard sidecar. */}}
{{- define "platform.temporalGuardPort" -}}8086{{- end -}}
{{/* Shared emptyDir mount for the guard's fetched JWKS file and persisted state. */}}
{{- define "platform.temporalTokenKeysPath" -}}/run/temporal-token-keys{{- end -}}
{{/* Projected ServiceAccount token and cluster CA mount for the guard container only. */}}
{{- define "platform.temporalGuardTokenPath" -}}/var/run/secrets/kubernetes.io/serviceaccount{{- end -}}
{{/* CLI arguments for python -m temporal_access.token_guard. Arg: root context. */}}
{{- define "platform.temporalGuardArgs" -}}
{{- $rule := include "platform.temporalTokenRuleName" . -}}
- --audience
- {{ printf "%s/rule-check" (include "platform.temporalTokenAddress" .) | quote }}
- --policy
- {{ $rule | quote }}
- --binding
- {{ $rule | quote }}
- --namespace
- {{ .Release.Namespace | quote }}
- --service-account
- {{ include "platform.temporalGuardServiceAccount" . | quote }}
- --keys-file
- {{ printf "%s/jwks.json" (include "platform.temporalTokenKeysPath" .) | quote }}
- --port
- {{ include "platform.temporalGuardPort" . | quote }}
- --api-server
- "https://kubernetes.default.svc"
- --token-file
- {{ printf "%s/token" (include "platform.temporalGuardTokenPath" .) | quote }}
- --ca-file
- {{ printf "%s/ca.crt" (include "platform.temporalGuardTokenPath" .) | quote }}
{{- end -}}
{{/*
Who may do what in Temporal, and the only place that says so: the lists of the rule and the pattern come from here.
issuedTo is `pod` for a token that only the kubelet gets, for a running pod, and `person` for one that only people get.
Returns JSON. Arg: root context.
*/}}
{{- define "platform.temporalGrants" -}}
{{- $grants := list -}}
{{- $common := dict "namespace" .Release.Namespace "temporalNamespace" .Values.workers.temporalNamespace -}}
{{- if .Values.workers.enabled -}}
{{- $grants = append $grants (merge (dict "serviceAccount" (include "platform.workersServiceAccount" .) "role" "write" "issuedTo" "pod") $common) -}}
{{- end -}}
{{- if .Values.temporal.server.config.namespaces.create -}}
{{- $grants = append $grants (merge (dict "serviceAccount" (include "platform.temporalNamespaceServiceAccount" .) "role" "admin" "issuedTo" "pod") $common) -}}
{{- end -}}
{{- $grants = append $grants (merge (dict "serviceAccount" (include "platform.temporalOperatorServiceAccount" .) "role" "admin" "issuedTo" "person") $common) -}}
{{- $grants | toJson -}}
{{- end -}}
{{/*
A release raises this number to end every token for Temporal in every installation. It is compared by itself and never
added to temporal.access.generation: one going up while the other goes down would cancel out.
*/}}
{{- define "platform.temporalTokenEpoch" -}}0{{- end -}}
{{- define "platform.temporalTokenGenerationSecret" -}}
{{- printf "%s-token-generation" (include "platform.temporalFullname" .) -}}
{{- end -}}
{{/*
What the Secret with the generation stores: number, epoch and digits. The digits are the stored ones, or new random ones
if a number differs from its stored value, in either direction, or if the stored digits do not have the right form. So
nobody without write access to the Secret can know the next generation in advance, and going back to an earlier number
does not bring its digits back.
Resolved once per render and cached in the root context, because the Secret and the rule must see the same digits.
Returns JSON. Arg: root context.
*/}}
{{- define "platform.temporalTokenGenerationData" -}}
{{- if not (hasKey . "_platformTemporalTokenGeneration") -}}
{{- $number := .Values.temporal.access.generation | int64 | toString -}}
{{- $epoch := include "platform.temporalTokenEpoch" . -}}
{{- $secret := lookup "v1" "Secret" .Release.Namespace (include "platform.temporalTokenGenerationSecret" .) -}}
{{- $stored := $secret.data | default dict -}}
{{- $digits := get $stored "digits" | b64dec -}}
{{- $unchanged := and (eq (get $stored "number" | b64dec) $number) (eq (get $stored "epoch" | b64dec) $epoch) -}}
{{- if not (and $unchanged (regexMatch "^[0-9a-f]{32}$" $digits)) -}}
{{- $digits = randAlphaNum 64 | sha256sum | trunc 32 -}}
{{- end -}}
{{- $_ := set . "_platformTemporalTokenGeneration" (dict "number" $number "epoch" $epoch "digits" $digits) -}}
{{- end -}}
{{- get . "_platformTemporalTokenGeneration" | toJson -}}
{{- end -}}
{{- define "platform.temporalTokenGeneration" -}}
{{- $data := include "platform.temporalTokenGenerationData" . | fromJson -}}
{{- printf "g%s-%s" $data.number $data.digits -}}
{{- end -}}
{{/* What every audience for this Temporal starts with. Installations in one cluster share Kubernetes' signing key, so the address keeps their tokens apart. */}}
{{- define "platform.temporalTokenAddress" -}}
{{- printf "%s.%s.svc" (include "platform.temporalService" .) .Release.Namespace -}}
{{- end -}}
{{- define "platform.temporalAudiencePrefix" -}}
{{- printf "%s/%s" (include "platform.temporalTokenAddress" .) (include "platform.temporalTokenGeneration" .) -}}
{{- end -}}
{{/* The audience that carries one permission. Call with (dict "root" $ "temporalNamespace" <name> "role" <role>). */}}
{{- define "platform.temporalAudience" -}}
{{- printf "%s/%s:%s" (include "platform.temporalAudiencePrefix" .root) .temporalNamespace .role -}}
{{- end -}}
{{/* The pattern with which Temporal can read namespace and role from such an audience. Arg: root context. */}}
{{- define "platform.temporalPermissionsPattern" -}}
{{- $namespaces := list -}}
{{- range $grant := include "platform.temporalGrants" . | fromJsonArray -}}
{{- $namespaces = append $namespaces (regexQuoteMeta $grant.temporalNamespace) -}}
{{- end -}}
{{- printf "^%s/(?P<namespace>%s):(?P<role>read|write|admin)$" (include "platform.temporalAudiencePrefix" . | regexQuoteMeta) (join "|" (uniq $namespaces)) -}}
{{- end -}}
{{/* A text as a CEL literal in single quotes. A quote, a backslash or a line break could change what the rule says. */}}
{{- define "platform.celString" -}}
{{- if regexMatch `['\\\r\n]` . -}}
{{- fail (printf "%q cannot be written into the rule for Temporal's tokens: a name must not contain a single quote, a backslash or a line break" .) -}}
{{- end -}}
{{- squote . -}}
{{- end -}}
{{/*
Name of the rule and its binding. They belong to the whole cluster, so the name ends in a hash of the release and its
namespace. It has at most 63 characters: 45 of the Temporal name, 8 and 10. Arg: root context.
*/}}
{{- define "platform.temporalTokenRuleName" -}}
{{- $installation := printf "%s/%s" .Release.Namespace .Release.Name -}}
{{- printf "%s-tokens-%s" (include "platform.temporalFullname" .) (sha256sum $installation | trunc 10) -}}
{{- end -}}
{{/* nodeSelector/affinity/tolerations for a pod spec. Arg: .Values.temporal.server or .Values.temporal.schema. Call via `with include ... | trim`. */}}
{{- define "platform.temporalScheduling" -}}
{{- with .nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/*
Generate a stable, collision-free Tailscale hostname.
*/}}
{{- define "platform.tailscaleHostname" -}}
{{- if .Values.caddyTailscale.hostname }}
{{- .Values.caddyTailscale.hostname }}
{{- else }}
{{- printf "%s-platform-%s" .Release.Namespace (trunc 4 (sha256sum .Release.Name)) }}
{{- end }}
{{- end }}

{{- define "platform.dnsEgress" -}}
{{- range $i, $e := .Values.networkPolicy.dnsEgress -}}
{{- if $i }}{{ "\n" }}{{ end -}}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {{ $e.namespace | quote }}
  ports:
    - protocol: UDP
      port: {{ int $e.port }}
    - protocol: TCP
      port: {{ int $e.port }}
{{- end -}}
{{- end -}}

{{/*
Byte count of a binary quantity written as <integer>Mi or <integer>Gi (the only forms the schema accepts for
dbMigrator.scratchSizeLimit). Call with the quantity string.
*/}}
{{- define "platform.quantityBytes" -}}
{{- $quantity := toString . -}}
{{- if hasSuffix "Gi" $quantity -}}
{{- printf "%d" (mul (int64 (trimSuffix "Gi" $quantity)) 1073741824) -}}
{{- else if hasSuffix "Mi" $quantity -}}
{{- printf "%d" (mul (int64 (trimSuffix "Mi" $quantity)) 1048576) -}}
{{- else -}}
{{- fail (printf "quantity %q must be written as <integer>Mi or <integer>Gi" $quantity) -}}
{{- end -}}
{{- end -}}

{{/*
First-party image reference; an empty tag resolves to the chart appVersion.
Call with (dict "image" .Values.<component>.image "root" $).
*/}}
{{- define "platform.firstPartyImage" -}}
{{- printf "%s:%s" .image.repository (.image.tag | default .root.Chart.AppVersion) -}}
{{- end -}}

{{/*
libpq connection variables for one role of this release's database cluster. The trust bundle must be mounted at
/etc/db-trust. Call with (dict "root" $ "database" <name> "user" <role>).
*/}}
{{- define "platform.pgEnv" -}}
- name: PGHOST
  value: {{ include "platform.databaseDNS" .root | quote }}
- name: PGPORT
  value: {{ .root.Values.database.port | quote }}
- name: PGDATABASE
  value: {{ .database | quote }}
- name: PGSSLMODE
  value: verify-full
- name: PGCHANNELBINDING
  value: require
- name: PGSSLROOTCERT
  value: /etc/db-trust/ca.crt
- name: PGUSER
  valueFrom:
    secretKeyRef:
      name: {{ include "platform.databaseCredential" (dict "root" .root "user" .user) }}
      key: username
- name: PGPASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "platform.databaseCredential" (dict "root" .root "user" .user) }}
      key: password
{{- end -}}

{{/*
Environment of an initContainer that takes a database backup before a migration. Only the PutObject-only writer
identity is referenced. Pair it with platform.dbBackupVolumes. Arg: root context.
*/}}
{{- define "platform.dbBackupEnv" -}}
- name: DB_BACKUP_S3_ENDPOINT
  value: {{ include "platform.rustfsURL" . | quote }}
- name: AWS_CA_BUNDLE
  value: /etc/rustfs-ca/ca.crt
- name: DB_BACKUP_AGE_RECIPIENTS
  value: {{ join "\n" .Values.dbMigrator.backupEncryption.recipients | quote }}
- name: DB_BACKUP_BUCKET
  value: {{ .Values.rustfs.dbBackupBucket | quote }}
- name: DB_BACKUP_SCRATCH_DIR
  value: /backup
# The emptyDir's size limit in bytes: the backup refuses a database whose dump and ciphertext cannot fit.
- name: DB_BACKUP_SCRATCH_LIMIT_BYTES
  value: {{ include "platform.quantityBytes" .Values.dbMigrator.scratchSizeLimit | quote }}
# The scratch volume outlives container restarts, so a failing migration backs up once per pod.
- name: DB_BACKUP_REUSE_POD_RECEIPT
  value: "1"
# PutObject-only identity; the RustFS root key is never referenced here.
- name: AWS_ACCESS_KEY_ID
  valueFrom:
    secretKeyRef:
      name: {{ include "platform.dbBackupWriterSecret" . }}
      key: accessKey
- name: AWS_SECRET_ACCESS_KEY
  valueFrom:
    secretKeyRef:
      name: {{ include "platform.dbBackupWriterSecret" . }}
      key: secretKey
- name: AWS_REGION
  value: {{ .Values.rustfs.bucketInit.region | quote }}
- name: HOME
  value: /tmp
- name: TMPDIR
  value: /tmp
{{- end -}}

{{/* Pod volumes of platform.dbBackupEnv: the RustFS CA, the backup scratch space and the migrator's /tmp. Arg: root context. */}}
{{- define "platform.dbBackupVolumes" -}}
{{ include "platform.rustfsTrustVolume" . }}
- name: backup-scratch
  emptyDir:
    sizeLimit: {{ .Values.dbMigrator.scratchSizeLimit | quote }}
- name: migrator-tmp
  emptyDir:
    sizeLimit: 64Mi
{{- end -}}

{{/*
The newest migration ID and the number of migrations of the Vikunja image, which vikunja-prepare compares with the
database. They are the ARGs VIKUNJA_MIGRATION_HEAD and VIKUNJA_MIGRATION_COUNT of images/vikunja/Dockerfile, which
the image build checks against the upstream source. Change the helper and both ARGs together. Returns JSON.
*/}}
{{- define "platform.vikunjaMigrations" -}}
{"head":"20261217124827","count":170}
{{- end -}}

{{/* The Vikunja listener port: fixed here, and the only place that writes the number. */}}
{{- define "platform.vikunjaPort" -}}
3456
{{- end -}}

{{/*
Environment of the two Vikunja containers (migrate and web). Registration, login, sharing and every other feature
that needs a browser, a mail server or a public URL is off. The database password is a file, never a variable.
Arg: root context.
*/}}
{{- define "platform.vikunjaEnv" -}}
- name: HOME
  value: /tmp
- name: VIKUNJA_SERVICE_ROOTPATH
  value: /tmp
- name: VIKUNJA_SERVICE_INTERFACE
  value: {{ printf ":%s" (include "platform.vikunjaPort" .) | quote }}
- name: VIKUNJA_AUTH_LOCAL_ENABLED
  value: "false"
- name: VIKUNJA_SERVICE_ENABLEREGISTRATION
  value: "false"
- name: VIKUNJA_SERVICE_ENABLELINKSHARING
  value: "false"
- name: VIKUNJA_SERVICE_ENABLECALDAV
  value: "false"
- name: VIKUNJA_SERVICE_ENABLETASKATTACHMENTS
  value: "false"
- name: VIKUNJA_SERVICE_ENABLETOTP
  value: "false"
- name: VIKUNJA_SERVICE_ENABLEUSERDELETION
  value: "false"
- name: VIKUNJA_SERVICE_ENABLEEMAILREMINDERS
  value: "false"
- name: VIKUNJA_BACKGROUNDS_ENABLED
  value: "false"
- name: VIKUNJA_WEBHOOKS_ENABLED
  value: "false"
# With CORS on and no public URL, Vikunja exits at start.
- name: VIKUNJA_CORS_ENABLE
  value: "false"
- name: VIKUNJA_METRICS_ENABLED
  value: "false"
- name: VIKUNJA_SENTRY_ENABLED
  value: "false"
- name: VIKUNJA_FILES_BASEPATH
  value: /tmp/files
- name: VIKUNJA_LOG_PATH
  value: /tmp/logs
- name: VIKUNJA_DATABASE_TYPE
  value: postgres
- name: VIKUNJA_DATABASE_HOST
  value: {{ printf "%s:%s" (include "platform.databaseDNS" .) (toString .Values.database.port) | quote }}
- name: VIKUNJA_DATABASE_DATABASE
  value: vikunja
- name: VIKUNJA_DATABASE_USER
  value: vikunja
- name: VIKUNJA_DATABASE_PASSWORD_FILE
  value: /etc/vikunja-db/password
- name: VIKUNJA_DATABASE_SSLMODE
  value: verify-full
- name: VIKUNJA_DATABASE_SSLROOTCERT
  value: /etc/db-trust/ca.crt
# The cluster allows 100 connections in total, and Vikunja's own default is 100.
- name: VIKUNJA_DATABASE_MAXOPENCONNECTIONS
  value: "10"
- name: VIKUNJA_DATABASE_MAXIDLECONNECTIONS
  value: "2"
{{- end -}}

{{/*
Environment of a container that calls Vikunja: its address and the file that holds its token. The names say Vikunja
because other trackers will get their own pair. Only the Vikunja server reads VIKUNJA_* as its own configuration, so
never add these to its pod. Arg: root context.
*/}}
{{- define "platform.vikunjaConsumerEnv" -}}
- name: VIKUNJA_URL
  value: {{ printf "http://%s:%s" (include "platform.serviceDNS" (dict "root" . "component" "vikunja")) (include "platform.vikunjaPort" .) | quote }}
- name: VIKUNJA_TOKEN_FILE
  value: /etc/vikunja/token
{{- end -}}

{{/* Mount of platform.vikunjaConsumerVolume. A directory, never a subPath: a subPath mount is not refreshed after a rotation. */}}
{{- define "platform.vikunjaConsumerMount" -}}
- name: vikunja-token
  mountPath: /etc/vikunja
  readOnly: true
{{- end -}}

{{/*
Pod volume holding one consumer's token as /etc/vikunja/token. Call with (dict "root" $ "component" <name>), where the
component is the literal vikunja-token-orchestrator or vikunja-token-dashboard.
*/}}
{{- define "platform.vikunjaConsumerVolume" -}}
- name: vikunja-token
  secret:
    secretName: {{ include "platform.resourceName" . }}
    defaultMode: 0440
    items:
      - key: token
        path: token
{{- end -}}
