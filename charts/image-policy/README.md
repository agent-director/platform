# image-policy

Installs one native `ValidatingAdmissionPolicy` and its binding. The API server evaluates the policy for every pod in the listed namespaces, so no webhook, service or pod is added to the cluster. A pod whose images are not on the approved list is refused.

The list is the platform's own images (written by the deploy command), the third-party images in `files/third-party-images.yaml`, and whatever `additionalImages` and `emergencyImages` add. It is part of the policy object. The policy compares each image as `repository@digest`; a tag in front of a digest is dropped, and a reference with two digests is refused.

## Install and upgrade

The chart is installed first, before the Postgres operator, `charts/platform` and `charts/agent-substrate`, and the deploy waits until the policy refuses a test pod (`tools/scripts/image_policy.py wait-active`). A new policy needs a few seconds to become active, and Helm does not wait for that.

The release is changed only through Helm. See [Repairing a manual change](#repairing-a-manual-change) if someone used `kubectl`.

Helm drops the values of an earlier release as soon as any value is passed. An upgrade without the generated values file would therefore empty `firstPartyImages` and refuse every first-party pod. The template refuses an empty `firstPartyImages` on every upgrade, and on a first install when `additionalImages`, `emergencyImages` or report mode are set.

Every rule of the schema is also checked in the templates, because `helm template --skip-schema-validation` removes the schema. The rules on an empty list and on the inventory exist only in the templates.

## Values

| Key | Default | Description |
| --- | --- | --- |
| `namespaces` | `platform`, `agent-substrate`, `agent-workloads`, `ate-system` | DNS labels, at least one, unique. The binding selects these by `kubernetes.io/metadata.name`. |
| `firstPartyImages` | `[]` | `ghcr.io/agent-director/<name>@sha256:<digest>`. A `:<tag>` form only with `allowTagReferences`. Empty in every checked-in file: base-image updates change first-party digests. |
| `additionalImages` | `[]` | `<repository>@sha256:<digest>`: third-party images of the other version during an upgrade or a rollback. A `:<tag>` form only with `allowTagReferences`. |
| `emergencyImages` | `[]` | Objects with `image` (digest form only), `reason`, `added` and `review_by` (`YYYY-MM-DD`). |
| `allowTagReferences` | `false` | Kind only (`values-kind.yaml`): the list approves a name, not content. |
| `includeTestImages` | `false` | Kind only: adds the inventory's `test` entries, such as the mock tailnet's Headscale. |
| `enforcement.mode` | `enforce` | `enforce` renders `[Deny, Audit]`. `report` renders `[Warn, Audit]`. |
| `enforcement.reason` | `""` | Required in report mode. Printed by `NOTES.txt` and kept in an annotation. |

No other keys are accepted (`additionalProperties: false`). A string such as `null`, `true`, `123` or `1e3` stays a string in the rendered objects.

## What is rendered

- `ValidatingAdmissionPolicy/<release>-approved-images` with `failurePolicy: Fail`. It matches CREATE and UPDATE of `pods` and `pods/ephemeralcontainers`. Annotations carry the list revision, the mode and reason, and both kind-only switches.
- `ValidatingAdmissionPolicyBinding/<release>-approved-images` with the namespace selector and the validation actions.

The policy has no `paramKind`, no `objectSelector`, no `namespaceSelector` and no `excludeResourceRules`. The revision is the first 12 characters of the SHA-256 of the sorted list joined by newlines; a refusal names it.

The `images-changed` condition lets a pod update that does not change an image (a label, for instance) through, so running pods that were admitted earlier can still be managed.

## Namespaces

`namespaces` in `values.yaml` lists only namespaces that a chart creates or uses. When a chart starts to use another one, add it there; when no chart uses one any more, remove it. The last step of a deploy fails when a covered namespace does not exist. `tools/scripts/image_policy.py check-upgrade` runs before a deploy changes anything. It refuses a list that lacks an image of a pod in the rendered platform or substrate chart, and names the image. The images that a controller chooses, such as the Postgres operator's, are not in a rendered pod; a unit test checks them. A deploy that renames a namespace changes the generated values file, and `check-upgrade` refuses an upgrade that would uncover a namespace that still exists.

## Repairing a manual change

A `kubectl patch` or `kubectl edit` of a field that the chart sets takes the field away from Helm. The next upgrade then stops with a conflict, also with `--force-conflicts`. `wait-active` refuses a policy or a binding with any unexpected field.

- If only `validationActions` was changed, patch it to exactly `["Audit"]` and upgrade. Do not patch it back to `["Deny", "Audit"]`: Helm still does not own the field then.

  ```sh
  kubectl --context <context> patch validatingadmissionpolicybinding image-policy-approved-images \
    --type=merge -p '{"spec":{"validationActions":["Audit"]}}'
  ```

- For any other change, delete the policy and the binding and upgrade. This includes an added field, which an upgrade would keep.

Nothing is enforced between the two commands of either repair, so run them together.

## Uninstalling

Uninstalling the release, or rolling back to a revision in report mode, ends enforcement in every namespace.

## Accepted limits

- Pods admitted before the policy, also pending ones, are not checked until they are replaced.
- Static pods run even if their mirror pod is refused. Node access (`oc debug node`, a hostPath to the kubelet's manifests or the runtime socket) bypasses admission.
- Images that `atelet` pulls for sandboxes are not pods. Images that a CSI driver pulls from volume attributes are not checked either; only native image volumes are.
- Only listed namespaces are covered. Deleting and recreating a listed one keeps coverage.
- `openshift-sandboxed-containers-operator` is not covered: OLM installs that operator.
- Whoever can change the policy, its binding or the Helm release can switch it off. Uninstalling the release, or rolling back to a report-mode revision, ends enforcement.
- With `allowTagReferences` the list approves a name, not content. Kind only.
- `review_by` of an emergency image is a reminder; an expired entry is still admitted.
- The RBAC guard in `tests/unit/test_image_policy_chart.py` checks this repository's charts, not rights that already exist in the cluster. The vendor operator chart is outside it; its `rbac.create` is held false by a chart contract test.
