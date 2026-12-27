{{/*
Expand the name of the chart.
*/}}
{{- define "agent-substrate.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "agent-substrate.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "agent-substrate.labels" -}}
helm.sh/chart: {{ include "agent-substrate.chart" . }}
{{ include "agent-substrate.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "agent-substrate.selectorLabels" -}}
app.kubernetes.io/name: {{ include "agent-substrate.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "agent-substrate.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/* Resource/Service/TLS contracts; all clients and certificates use these names. */}}
{{- define "agent-substrate.resourceName" -}}
{{- printf "%s-%s" (include "agent-substrate.fullname" .root | trunc (sub 62 (len .component) | int) | trimSuffix "-") .component -}}
{{- end -}}
{{- define "agent-substrate.apiService" -}}
{{- include "agent-substrate.resourceName" (dict "root" . "component" "ateapi") -}}
{{- end -}}
{{- define "agent-substrate.apiDNS" -}}
{{- printf "%s.%s.svc.cluster.local" (include "agent-substrate.apiService" .) .Release.Namespace -}}
{{- end -}}
{{- define "agent-substrate.apiPort" -}}
{{- .Values.ateapi.service.port | int -}}
{{- end -}}
{{- define "agent-substrate.tlsSecret" -}}
{{- default (include "agent-substrate.resourceName" (dict "root" . "component" "tls")) .Values.tls.secretName -}}
{{- end -}}
{{- define "agent-substrate.credentialSecret" -}}
{{- default (include "agent-substrate.tlsSecret" .) .Values.tls.existingBundleSecret -}}
{{- end -}}
{{- define "agent-substrate.apiConfigName" -}}
{{- include "agent-substrate.resourceName" (dict "root" . "component" "apiconfig") -}}
{{- end -}}
{{- define "agent-substrate.admissionPolicyName" -}}
{{- include "agent-substrate.resourceName" (dict "root" . "component" "sandboxconfig-assets") -}}
{{- end -}}
{{- define "agent-substrate.actorJwtIssuer" -}}
{{- if .Values.ateapi.actorJwtIssuer -}}
{{- .Values.ateapi.actorJwtIssuer -}}
{{- else -}}
{{- printf "https://%s.%s.svc" (include "agent-substrate.resourceName" (dict "root" . "component" "idp")) .Release.Namespace -}}
{{- end -}}
{{- end -}}
{{- define "agent-substrate.bootstrapOwners" -}}
{{- if .Values.ateapi.authz.bootstrapOwners -}}
{{- .Values.ateapi.authz.bootstrapOwners | join "," -}}
{{- else -}}
{{- printf "system:serviceaccount:%s:%s-admin" .Release.Namespace (include "agent-substrate.fullname" .) -}}
{{- end -}}
{{- end -}}
{{- define "agent-substrate.controllerSpiffeId" -}}
{{- default (printf "spiffe://%s/ns/%s/sa/%s-controller" .Values.ateapi.spiffe.trustDomain .Release.Namespace (include "agent-substrate.fullname" .)) .Values.ateapi.spiffe.controllerId -}}
{{- end -}}
{{- define "agent-substrate.apiServerSidecarSpiffeId" -}}
{{- default (printf "spiffe://%s/ns/%s/sa/%s-api" .Values.ateapi.spiffe.trustDomain .Release.Namespace (include "agent-substrate.fullname" .)) .Values.ateapi.spiffe.apiServerSidecarId -}}
{{- end -}}
{{- define "agent-substrate.egressGatewaySpiffeIds" -}}
{{- if .Values.ateapi.spiffe.egressGatewayIds -}}
{{- .Values.ateapi.spiffe.egressGatewayIds | toJson -}}
{{- else -}}
{{- list (printf "spiffe://%s/ns/%s/sa/atenet-egress" .Values.ateapi.spiffe.trustDomain .Release.Namespace) | toJson -}}
{{- end -}}
{{- end -}}
{{- define "agent-substrate.ingressRouterSpiffeId" -}}
{{- default (printf "spiffe://%s/ns/%s/sa/atenet-router" .Values.ateapi.spiffe.trustDomain .Release.Namespace) .Values.ateapi.spiffe.ingressRouterId -}}
{{- end -}}
{{- define "agent-substrate.podSecurityContext" -}}
runAsNonRoot: {{ .Values.podSecurityContext.runAsNonRoot }}
{{- if not (kindIs "invalid" .Values.podSecurityContext.runAsUser) }}
runAsUser: {{ int .Values.podSecurityContext.runAsUser }}
{{- end }}
{{- if not (kindIs "invalid" .Values.podSecurityContext.runAsGroup) }}
runAsGroup: {{ int .Values.podSecurityContext.runAsGroup }}
{{- end }}
{{- if not (kindIs "invalid" .Values.podSecurityContext.fsGroup) }}
fsGroup: {{ int .Values.podSecurityContext.fsGroup }}
{{- end }}
{{- with .Values.podSecurityContext.seccompProfile }}
seccompProfile:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
{{/*
Resolve chart-managed TLS data once per render. Helm shares this chart's root
context across its templates; cache there, not in persisted/user-supplied Values.
The Secret and both rollout checksums must consume the same issued credentials.
*/}}
{{- define "agent-substrate.tlsData" -}}
{{- if not (hasKey . "_agentSubstrateTLSData") -}}
{{- $secretName := include "agent-substrate.tlsSecret" . }}
{{- $secret := lookup "v1" "Secret" .Release.Namespace $secretName }}
{{- $caCert := "" }}
{{- $tlsCert := "" }}
{{- $tlsKey := "" }}
{{- $retainedValid := false }}
{{- if and $secret $secret.data }}
{{- if and (index $secret.data "tls.crt") (index $secret.data "tls.key") (index $secret.data "ca.crt") }}
{{- if hasPrefix (printf "-----BEGIN %s-----" "PRIVATE KEY") (index $secret.data "tls.key" | b64dec | trim) }}
{{- $retainedValid = true }}
{{- end }}
{{- end }}
{{- end }}
{{- if $retainedValid }}
{{- $retained := buildCustomCert (index $secret.data "tls.crt") (index $secret.data "tls.key") }}
{{- $caCert = index $secret.data "ca.crt" | b64dec }}
{{- $tlsCert = $retained.Cert }}
{{- $tlsKey = $retained.Key }}
{{- else }}
{{- $ca := genCA "agent-substrate-ca" 365 }}
{{- $service := include "agent-substrate.apiService" . }}
{{- $cert := genSignedCertWithKey $service nil (list $service (printf "%s.%s.svc" $service .Release.Namespace) (include "agent-substrate.apiDNS" .)) 365 $ca (genPrivateKey "ed25519") }}
{{- $caCert = $ca.Cert }}
{{- $tlsCert = $cert.Cert }}
{{- $tlsKey = $cert.Key }}
{{- end }}
{{- $authConfig := dict "jwtProviders" (list (dict "name" "cluster-idp" "issuer" (include "agent-substrate.actorJwtIssuer" .) "audiences" (list "agent-substrate") "certificateAuthorityFile" "/etc/tls/ca.crt")) }}
{{- $data := dict
      "bundle.pem" (printf "%s\n%s\n%s" $tlsKey $tlsCert $caCert | b64enc)
      "ca.crt" ($caCert | b64enc)
      "tls.crt" ($tlsCert | b64enc)
      "tls.key" ($tlsKey | b64enc)
      "empty.json" ("{}" | b64enc)
      "auth.yaml" ($authConfig | toYaml | b64enc) }}
{{- $_ := set . "_agentSubstrateTLSData" $data }}
{{- end -}}
{{- get . "_agentSubstrateTLSData" | toJson -}}
{{- end -}}

{{- define "agent-substrate.tlsChecksum" -}}
{{- if and (not .Values.global.tls.useOcpServingCert) (not .Values.tls.existingBundleSecret) -}}
{{- include "agent-substrate.tlsData" . | sha256sum -}}
{{- else if .Values.tls.existingBundleSecret -}}
{{- $bundle := lookup "v1" "Secret" .Release.Namespace .Values.tls.existingBundleSecret -}}
{{- if and $bundle $bundle.data -}}
{{- (dict "bundle.pem" (index $bundle.data "bundle.pem") "ca.crt" (index $bundle.data "ca.crt") "auth.yaml" (index $bundle.data "auth.yaml") "empty.json" (index $bundle.data "empty.json")) | toJson | sha256sum -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "agent-substrate.databaseCredential" -}}
{{- default (printf "%s.%s.credentials.postgresql.acid.zalan.do" (.Values.database.user | replace "_" "-") .Values.database.host) .Values.database.credentialSecret -}}
{{- end -}}
{{/* Key of the CA in both trust ConfigMaps: the OpenShift service CA writes its own. Arg: root context. */}}
{{- define "agent-substrate.caKey" -}}
{{- ternary "service-ca.crt" "ca.crt" .Values.global.tls.useOcpServingCert -}}
{{- end -}}
{{/*
Checksum of the RustFS key and CA that were copied into this namespace, or nothing when neither is visible to lookup.
objectstore-plugin reads both only at start. Anyone who may read the Deployment sees the checksum, so the key goes
through scrypt (derivePassword) first: a plain hash would let them test guesses of a weak key quickly. Arg: root context.
*/}}
{{- define "agent-substrate.rustfsChecksum" -}}
{{- $auth := lookup "v1" "Secret" .Release.Namespace .Values.rustfs.secretName | default dict -}}
{{- $trust := lookup "v1" "ConfigMap" .Release.Namespace .Values.rustfs.trustConfigMap | default dict -}}
{{- if or $auth.data $trust.data -}}
{{- $slowKey := derivePassword 1 "maximum" (toJson $auth.data) "rustfs" "rustfs-rollout-checksum" -}}
{{- dict "auth" $slowKey "trust" $trust.data | toJson | sha256sum -}}
{{- end -}}
{{- end -}}
{{/* The same for the database credential, which ateapi reads only at start. Arg: root context. */}}
{{- define "agent-substrate.databaseChecksum" -}}
{{- $credential := lookup "v1" "Secret" .Release.Namespace (include "agent-substrate.databaseCredential" .) | default dict -}}
{{- with $credential.data -}}
{{- derivePassword 1 "maximum" (toJson (pick . "username" "password")) "database" "database-rollout-checksum" | sha256sum -}}
{{- end -}}
{{- end -}}
{{- define "agent-substrate.databaseDNS" -}}
{{- printf "%s.%s.svc.cluster.local" .Values.database.host .Values.platformNamespace -}}
{{- end -}}

{{/*
Dynamically resolve Kubernetes API Server Egress CIDRs
*/}}
{{- define "agent-substrate.apiServerEgress" -}}
{{- if .Values.global.apiServerCIDRs }}
{{- range .Values.global.apiServerCIDRs }}
- ipBlock:
    cidr: {{ . }}
{{- end }}
{{- else }}
{{- $endpoints := lookup "v1" "Endpoints" "default" "kubernetes" }}
{{- if $endpoints }}
{{- range $subset := $endpoints.subsets }}
{{- range $address := $subset.addresses }}
- ipBlock:
    cidr: {{ $address.ip }}/{{ ternary 128 32 (contains ":" $address.ip) }}
{{- end }}
{{- end }}
{{- end }}
{{- $svc := lookup "v1" "Service" "default" "kubernetes" }}
{{- if $svc }}
- ipBlock:
    cidr: {{ $svc.spec.clusterIP }}/{{ ternary 128 32 (contains ":" $svc.spec.clusterIP) }}
{{- end }}
{{- end }}
{{- end }}

{{- define "agent-substrate.dnsEgress" -}}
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

{{- define "agent-substrate.otlpEgress" -}}
{{- if and .Values.otel.otlpEndpoint .Values.otel.egress.namespace -}}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {{ .Values.otel.egress.namespace | quote }}
  ports:
    - protocol: TCP
      port: {{ int .Values.otel.egress.port }}
{{- end -}}
{{- end -}}

{{- define "agent-substrate.otelCommonEnv" -}}
- name: POD_NAMESPACE
  valueFrom:
    fieldRef:
      fieldPath: metadata.namespace
- name: POD_NAME
  valueFrom:
    fieldRef:
      fieldPath: metadata.name
- name: POD_UID
  valueFrom:
    fieldRef:
      fieldPath: metadata.uid
- name: OTEL_RESOURCE_ATTRIBUTES
  value: k8s.namespace.name=$(POD_NAMESPACE),k8s.pod.name=$(POD_NAME),k8s.pod.uid=$(POD_UID),service.instance.id=$(POD_UID)
- name: OTEL_TRACES_EXPORTER
  value: {{ .Values.otel.tracesExporter | quote }}
{{- if .Values.otel.otlpEndpoint }}
- name: OTEL_EXPORTER_OTLP_ENDPOINT
  value: {{ .Values.otel.otlpEndpoint | quote }}
{{- end }}
{{- end -}}
