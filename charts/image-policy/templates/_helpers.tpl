{{/*
At most 63 characters: the release name is cut to 47 and the suffix adds 16.
*/}}
{{- define "image-policy.policyName" -}}
{{- printf "%s-approved-images" (.Release.Name | trunc 47 | trimSuffix "-") -}}
{{- end -}}

{{/*
The one place the release state is read. Helm drops the earlier values of a release as soon as
any value is given, so an upgrade without the generated values file would empty the list.
*/}}
{{- define "image-policy.refuseEmptyListOnUpgrade" -}}
{{- if and .Release.IsUpgrade (not .Values.firstPartyImages) -}}
{{- fail "firstPartyImages is empty on an upgrade; pass the generated values file (see charts/image-policy/README.md)" -}}
{{- end -}}
{{- end -}}

{{/* Patterns of the references. Every one excludes quotes, backslashes, spaces and newlines. */}}
{{- define "image-policy.pattern.namespace" -}}
[a-z0-9]([-a-z0-9]*[a-z0-9])?
{{- end -}}
{{- define "image-policy.pattern.firstParty" -}}
ghcr\.io/agent-director/[a-z0-9][a-z0-9._-]*
{{- end -}}
{{- define "image-policy.pattern.repository" -}}
[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)+
{{- end -}}
{{- define "image-policy.pattern.digest" -}}
sha256:[0-9a-f]{64}
{{- end -}}
{{- define "image-policy.pattern.tag" -}}
[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}
{{- end -}}
{{- define "image-policy.pattern.date" -}}
[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])
{{- end -}}

{{/* Fails unless the value is a list of strings. */}}
{{- define "image-policy.stringList" -}}
{{- if not (kindIs "slice" .value) -}}
{{- fail (printf "%s must be a list" .name) -}}
{{- end -}}
{{- $name := .name -}}
{{- range .value -}}
{{- if not (kindIs "string" .) -}}
{{- fail (printf "%s entry %v is not a string" $name .) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
The third-party inventory as a JSON list of repository@digest. It checks every entry, also those
that the values leave out, so that a typo in a scope cannot drop an image silently.
*/}}
{{- define "image-policy.inventory" -}}
{{- $parsed := .Files.Get "files/third-party-images.yaml" | fromYaml -}}
{{- if hasKey $parsed "Error" -}}
{{- fail (printf "the inventory is not valid YAML: %s" $parsed.Error) -}}
{{- end -}}
{{- if not (kindIs "slice" $parsed.images) -}}
{{- fail "the inventory has no images" -}}
{{- end -}}
{{- if not $parsed.images -}}
{{- fail "the inventory has no images" -}}
{{- end -}}
{{- $repository := printf "^%s$" (include "image-policy.pattern.repository" .) -}}
{{- $digest := printf "^%s$" (include "image-policy.pattern.digest" .) -}}
{{- $entries := list -}}
{{- range $parsed.images -}}
{{- $entry := . -}}
{{- if not (kindIs "map" $entry) -}}
{{- fail (printf "inventory entry %v is not a mapping" $entry) -}}
{{- end -}}
{{- range $key := list "repository" "digest" "scope" -}}
{{- if not (kindIs "string" (index $entry $key)) -}}
{{- fail (printf "inventory entry %v needs repository, digest and scope as strings" $entry) -}}
{{- end -}}
{{- end -}}
{{- if not (regexMatch $repository $entry.repository) -}}
{{- fail (printf "inventory repository %q is not <host>/<path>" $entry.repository) -}}
{{- end -}}
{{- if not (regexMatch $digest $entry.digest) -}}
{{- fail (printf "inventory digest of %q is not sha256:<64 hex digits>" $entry.repository) -}}
{{- end -}}
{{- if not (has $entry.scope (list "platform" "runtime" "test")) -}}
{{- fail (printf "inventory scope of %q is %q, not platform, runtime or test" $entry.repository $entry.scope) -}}
{{- end -}}
{{- if or (ne $entry.scope "test") $.Values.includeTestImages -}}
{{- $entries = append $entries (printf "%s@%s" $entry.repository $entry.digest) -}}
{{- end -}}
{{- end -}}
{{- $entries | toJson -}}
{{- end -}}

{{/*
Every check on the values. The schema has most of them too, but helm template
--skip-schema-validation removes it, so each of its rules is also checked here. The rules on an
empty list and on the inventory exist only here.
*/}}
{{- define "image-policy.validate" -}}
{{- $values := .Values -}}
{{- range $key, $_ := $values -}}
{{- if not (has $key (list "namespaces" "firstPartyImages" "additionalImages" "emergencyImages" "allowTagReferences" "includeTestImages" "enforcement")) -}}
{{- fail (printf "unknown value %q" $key) -}}
{{- end -}}
{{- end -}}
{{- range $name := list "allowTagReferences" "includeTestImages" -}}
{{- if not (kindIs "bool" (index $values $name)) -}}
{{- fail (printf "%s must be true or false" $name) -}}
{{- end -}}
{{- end -}}

{{- $enforcement := $values.enforcement -}}
{{- if not (kindIs "map" $enforcement) -}}
{{- fail "enforcement must be a map" -}}
{{- end -}}
{{- range $key, $_ := $enforcement -}}
{{- if not (has $key (list "mode" "reason")) -}}
{{- fail (printf "unknown value %q" (printf "enforcement.%s" $key)) -}}
{{- end -}}
{{- end -}}
{{- if not (has $enforcement.mode (list "enforce" "report")) -}}
{{- fail "enforcement.mode must be enforce or report" -}}
{{- end -}}
{{- if not (kindIs "string" $enforcement.reason) -}}
{{- fail "enforcement.reason must be a string" -}}
{{- end -}}
{{- if and (eq $enforcement.mode "report") (not (trim $enforcement.reason)) -}}
{{- fail "enforcement.reason is required in report mode" -}}
{{- end -}}

{{- include "image-policy.stringList" (dict "name" "namespaces" "value" $values.namespaces) -}}
{{- if not $values.namespaces -}}
{{- fail "namespaces must not be empty" -}}
{{- end -}}
{{- $namespace := printf "^%s$" (include "image-policy.pattern.namespace" .) -}}
{{- $seen := dict -}}
{{- range $values.namespaces -}}
{{- if gt (len .) 63 -}}
{{- fail (printf "namespaces entry %q is longer than 63 characters" .) -}}
{{- end -}}
{{- if not (regexMatch $namespace .) -}}
{{- fail (printf "namespaces entry %q is not a DNS label" .) -}}
{{- end -}}
{{- if hasKey $seen . -}}
{{- fail (printf "namespaces entry %q is listed twice" .) -}}
{{- end -}}
{{- $_ := set $seen . true -}}
{{- end -}}

{{- $digest := include "image-policy.pattern.digest" . -}}
{{- $tag := include "image-policy.pattern.tag" . -}}
{{- $reference := printf "@%s" $digest -}}
{{- if $values.allowTagReferences -}}
{{- $reference = printf "(@%s|:%s)" $digest $tag -}}
{{- end -}}

{{- include "image-policy.stringList" (dict "name" "firstPartyImages" "value" $values.firstPartyImages) -}}
{{- $firstParty := printf "^%s%s$" (include "image-policy.pattern.firstParty" .) $reference -}}
{{- range $values.firstPartyImages -}}
{{- if not (regexMatch $firstParty .) -}}
{{- fail (printf "firstPartyImages entry %q is not ghcr.io/agent-director/<name>@sha256:<digest> (a tag only with allowTagReferences)" .) -}}
{{- end -}}
{{- end -}}

{{- include "image-policy.stringList" (dict "name" "additionalImages" "value" $values.additionalImages) -}}
{{- $additional := printf "^%s%s$" (include "image-policy.pattern.repository" .) $reference -}}
{{- range $values.additionalImages -}}
{{- if not (regexMatch $additional .) -}}
{{- fail (printf "additionalImages entry %q is not <repository>@sha256:<digest> (a tag only with allowTagReferences)" .) -}}
{{- end -}}
{{- end -}}

{{- if not (kindIs "slice" $values.emergencyImages) -}}
{{- fail "emergencyImages must be a list" -}}
{{- end -}}
{{- $emergency := printf "^%s@%s$" (include "image-policy.pattern.repository" .) $digest -}}
{{- $date := printf "^%s$" (include "image-policy.pattern.date" .) -}}
{{- range $values.emergencyImages -}}
{{- $entry := . -}}
{{- if not (kindIs "map" $entry) -}}
{{- fail (printf "emergencyImages entry %v must hold exactly image, reason, added and review_by as strings" $entry) -}}
{{- end -}}
{{- if ne (len $entry) 4 -}}
{{- fail (printf "emergencyImages entry %v must hold exactly image, reason, added and review_by as strings" $entry) -}}
{{- end -}}
{{- range $key := list "image" "reason" "added" "review_by" -}}
{{- if not (kindIs "string" (index $entry $key)) -}}
{{- fail (printf "emergencyImages entry %v must hold exactly image, reason, added and review_by as strings" $entry) -}}
{{- end -}}
{{- end -}}
{{- if not (regexMatch $emergency $entry.image) -}}
{{- fail (printf "emergencyImages image %q is not <repository>@sha256:<digest>; a tag is never accepted here" $entry.image) -}}
{{- end -}}
{{- if not (trim $entry.reason) -}}
{{- fail (printf "emergencyImages reason of %q is empty" $entry.image) -}}
{{- end -}}
{{- if not (regexMatch $date $entry.added) -}}
{{- fail (printf "emergencyImages added of %q is not a date written YYYY-MM-DD" $entry.image) -}}
{{- end -}}
{{- if not (regexMatch $date $entry.review_by) -}}
{{- fail (printf "emergencyImages review_by of %q is not a date written YYYY-MM-DD" $entry.image) -}}
{{- end -}}
{{- end -}}

{{- if not $values.firstPartyImages -}}
{{- if $values.additionalImages -}}
{{- fail "additionalImages is set but firstPartyImages is empty; pass the generated values file" -}}
{{- end -}}
{{- if $values.emergencyImages -}}
{{- fail "emergencyImages is set but firstPartyImages is empty; pass the generated values file" -}}
{{- end -}}
{{- if eq $enforcement.mode "report" -}}
{{- fail "report mode is set but firstPartyImages is empty; pass the generated values file" -}}
{{- end -}}
{{- end -}}

{{- $_ := include "image-policy.inventory" . -}}
{{- end -}}

{{/* The approved list as JSON: sorted, unique. Read it with fromJsonArray. */}}
{{- define "image-policy.approvedImages" -}}
{{- include "image-policy.validate" . -}}
{{- $inventory := include "image-policy.inventory" . | fromJsonArray -}}
{{- $emergency := list -}}
{{- range .Values.emergencyImages -}}
{{- $emergency = append $emergency .image -}}
{{- end -}}
{{- concat .Values.firstPartyImages .Values.additionalImages $emergency $inventory | sortAlpha | uniq | toJson -}}
{{- end -}}

{{/* What helm install prints after the release. */}}
{{- define "image-policy.notes" -}}
{{- $_ := include "image-policy.validate" . -}}
{{- if eq .Values.enforcement.mode "report" -}}
WARNING: the policy {{ include "image-policy.policyName" . }} is in report mode. It warns about pods
with unapproved images and no longer refuses them.
Reason: {{ .Values.enforcement.reason }}
Switch back with a helm upgrade that sets enforcement.mode to enforce.
{{ end -}}
{{- end -}}

{{/* The first 12 characters of the SHA-256 of the list, joined by newlines. Call it with the list. */}}
{{- define "image-policy.revision" -}}
{{- join "\n" . | sha256sum | trunc 12 -}}
{{- end -}}
