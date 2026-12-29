#!/bin/bash
# Is an admission rule in the cluster the one that its installed Helm release holds? Changes nothing.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"
run() { mise exec -- "$@"; }

# Statuses of their own: any other one, such as 1 or 2, says that this script failed, and never that the rule is whole.
DIFFERENT=10
CANNOT_READ=11

usage() {
    printf '%s\n' 'Usage: tools/scripts/check-token-rule.sh <context> <release> <namespace> <name>' \
        'Compares the spec of the ValidatingAdmissionPolicy <name> and of its binding with the installed Helm release.' \
        'Prints "same" (exit status 0), "different" with the object (10), or "cannot read" with the reason (11).' \
        'It sees only the present: a change that was undone leaves no trace here.' \
        'It needs the right to read the release, and to get and create both kinds of object, because the API server fills in' \
        'their defaults in a dry run. Nothing is created.'
}
if [[ $# -eq 1 && ("$1" == --help || "$1" == -h) ]]; then usage; exit 0; fi
if [[ $# -ne 4 || -z "$1" || -z "$2" || -z "$3" || -z "$4" ]]; then usage >&2; exit 2; fi
for arg in "$1" "$2" "$3" "$4"; do
    case "$arg" in -*) usage >&2; exit 2 ;; esac
done
CONTEXT=$1
RELEASE=$2
NAMESPACE=$3
NAME=$4
# Some of these variables win over helm's --kube-context, and the release could come from another cluster than the rule.
unset "${!HELM_KUBE@}"

cannot_read() { printf 'cannot read: %s\n' "$*"; exit "$CANNOT_READ"; }
kube() { run kubectl --context "$CONTEXT" --request-timeout=15s "$@"; }
release() { run helm "$@" "$RELEASE" --namespace "$NAMESPACE" --kube-context "$CONTEXT"; }

# The documents of a manifest that are a policy or a binding. A release also holds Secrets, and kinds that kubectl may not
# know, so nothing else leaves this function.
only_rules() {
    awk '
        function finish() { if (wanted) printf "---\n%s", text; text = ""; wanted = 0 }
        /^---/ { finish(); next }
        /^kind: ValidatingAdmissionPolicy(Binding)?$/ { wanted = 1 }
        { text = text $0 "\n" }
        END { finish() }
    '
}

# Sets RULE to the policy and the binding that a revision of the release holds, one line each, with the API server's
# defaults. RULE stays empty if the revision holds neither.
read_revision() {
    local revision="$1" documents
    RULE=
    documents=$(release get manifest --revision "$revision" | only_rules) \
        || cannot_read "revision $revision of release $RELEASE"
    [[ -n "$documents" ]] || return 0
    # Under another name, because a dry run refuses to create what exists.
    documents=$(printf '%s\n' "$documents" | kube create --dry-run=client -o json -f - | run jq -c --arg name "$NAME" '
        select(.metadata.name == $name)
        | {apiVersion, kind, metadata: {name: ("check-" + $name)}, spec}') \
        || cannot_read "the rule in revision $revision of release $RELEASE"
    [[ -n "$documents" ]] || return 0
    RULE=$(printf '%s\n' "$documents" | kube create --dry-run=server -o json -f - | run jq -cS '{kind, spec}' | LC_ALL=C sort) \
        || cannot_read "no dry run of the rule in revision $revision of release $RELEASE"
    run jq -es 'map(.kind) == ["ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"]' <<< "$RULE" > /dev/null \
        || cannot_read "revision $revision of release $RELEASE does not hold exactly one policy and one binding named $NAME"
}

# An object that does not exist is an empty answer with status 0. Any other failure is no answer.
LIVE_POLICY=$(kube get validatingadmissionpolicy "$NAME" --ignore-not-found -o json | run jq -cS '{kind, spec}') \
    || cannot_read "the policy $NAME in the cluster"
LIVE_BINDING=$(kube get validatingadmissionpolicybinding "$NAME" --ignore-not-found -o json | run jq -cS '{kind, spec}') \
    || cannot_read "the binding $NAME in the cluster"

HISTORY=$(release history -o json) || cannot_read "the history of release $RELEASE"
# The deployed revision and every later one: after a failed upgrade the cluster may hold the rule of any of them, and each
# is whole. Without a deployed revision, all of them count if none was superseded. Otherwise, for example after a failed
# rollback, the history does not tell which revision the cluster had before, so there is no answer.
REVISIONS=$(run jq -er '(map(select(.status == "deployed").revision) | max) as $deployed
    | if $deployed == null and any(.[]; .status == "superseded") then empty
      else map(.revision | select(. >= ($deployed // 0)))[] end' <<< "$HISTORY") \
    || cannot_read "no deployed revision in the history of release $RELEASE; after a failed rollback, deploy again first"

ACCEPTED=$'\n'
for revision in $REVISIONS; do
    read_revision "$revision"
    [[ -n "$RULE" ]] || continue
    if [[ "$RULE" == "$LIVE_POLICY"$'\n'"$LIVE_BINDING" ]]; then
        printf 'same: %s is the rule of revision %s of release %s\n' "$NAME" "$revision" "$RELEASE"
        exit 0
    fi
    ACCEPTED+=$RULE$'\n'
done
[[ "$ACCEPTED" != $'\n' ]] || cannot_read "release $RELEASE holds no ValidatingAdmissionPolicy named $NAME"

report() {
    local kind="$1" live="$2"
    if [[ -z "$live" ]]; then
        printf 'different: %s/%s is missing\n' "$kind" "$NAME"
    elif [[ "$ACCEPTED" != *$'\n'"$live"$'\n'* ]]; then
        printf 'different: %s/%s is not the one of release %s\n' "$kind" "$NAME" "$RELEASE"
    fi
}
FOUND=$(report ValidatingAdmissionPolicy "$LIVE_POLICY"; report ValidatingAdmissionPolicyBinding "$LIVE_BINDING")
printf '%s\n' "${FOUND:-different: the policy and the binding $NAME belong to different revisions of release $RELEASE}"
exit "$DIFFERENT"
