# image-policy

Installs one native `ValidatingAdmissionPolicy` and its binding. The API server evaluates the policy for every pod in the listed namespaces, so no webhook, service or pod is added to the cluster. A pod whose images are not on the approved list is refused.

The list is the platform's own images (written by the deploy command), the third-party images in `files/third-party-images.yaml`, and whatever `additionalImages`, `previousImages` and `emergencyImages` add. It is part of the policy object. The policy compares each image as `repository@digest`; a tag in front of a digest is dropped, and a reference with two digests is refused.

## Install and upgrade

**A plain `helm install` of `charts/platform` or `charts/agent-substrate` installs no image policy**, so nothing checks their images. `make deploy` installs it for kind clusters with tags. For production clusters, `tools/scripts/image_policy.py approve` verifies a released version's signed evidence and writes digest-pinned values files and exported charts; see [Approving images for a cluster](../../CONTRIBUTING.md#approving-images-for-a-cluster).

The deploy installs the chart twice:

1. Before the Postgres operator, `charts/platform` and `charts/agent-substrate`, with the images of this version, and in `previousImages` every image of the live list. A pod of the running version that restarts during the upgrade is therefore not refused.
2. After the last rollout, with `previousImages: []`. An image is revoked only by this last policy step. It waits first until no pod, Deployment, StatefulSet, DaemonSet or unfinished Job in a covered namespace uses an image that the new list lacks (`image_policy.py wait-unused`), because the Postgres operator can still be replacing a database pod. A CronJob that uses such an image stops the deploy at once, by name, because nothing would replace it: change its image, delete it, or list the image in `IMAGE_POLICY_VALUES`.

After each, the deploy waits until the live policy equals the rendered one, with no image or namespace more or less, and refuses a test pod (`tools/scripts/image_policy.py wait-active`). A new policy needs a few seconds to become active, and Helm does not wait for that.

A deploy that stops before its last policy step leaves the images of earlier versions approved. A deploy that fails after it approves only the new version. The last line of a failed deploy says which of the two applies. [Going back to the previous version](../../CONTRIBUTING.md#going-back-to-the-previous-version) covers both, and a version from before the policy. The first deploy with the policy on a cluster that already runs the platform has no earlier list, so a pod of the old version that is recreated before that deploy ends is refused.

The release is changed only through Helm. See [Repairing a manual change](#repairing-a-manual-change) if someone used `kubectl`.

Helm drops the values of an earlier release as soon as any value is passed. An upgrade without the generated values file would therefore empty `firstPartyImages` and refuse every first-party pod, so the chart does not render with an empty `firstPartyImages`. Lint and scanners use `ci/test-images-values.yaml`, whose one image does not exist.

Every rule of the schema is also checked in the templates, because `helm template --skip-schema-validation` removes the schema. The rules on an empty list and on the inventory exist only in the templates.

## Values

| Key | Default | Description |
| --- | --- | --- |
| `namespaces` | `platform`, `agent-substrate`, `agent-workloads`, `ate-system` | DNS labels, at least one, unique. `default`, `kube-*`, `openshift` and `openshift-*` are refused, because the policy would refuse the cluster's own pods there. The binding selects these by `kubernetes.io/metadata.name`. |
| `firstPartyImages` | `[]` | At least one. `ghcr.io/agent-director/<name>@sha256:<digest>`. A `:<tag>` form only with `allowTagReferences`. Empty in every checked-in file: base-image updates change first-party digests. |
| `additionalImages` | `[]` | `<repository>@sha256:<digest>`: images beyond the inventory. The registry host has a dot and may have a port. A `:<tag>` form only with `allowTagReferences`. |
| `previousImages` | `[]` | Written like `additionalImages`. The deploy command sets it to the live list while an upgrade or a rollback is in progress; a caller's file cannot. |
| `emergencyImages` | `[]` | Objects with `image` (digest form only), `reason`, `added` and `review_by` (`YYYY-MM-DD`). |
| `allowTagReferences` | `false` | Kind and disposable CI MicroShift clusters only (`values-kind.yaml`): the list approves a name, not content. |
| `includeTestImages` | `false` | Kind and disposable CI MicroShift clusters only (`values-mock-tailnet.yaml`, with `MOCK_TAILNET=true`): adds the inventory's `test` entries, such as the mock tailnet's Headscale. |
| `enforcement.mode` | `enforce` | `enforce` renders `[Deny, Audit]`. `report` renders `[Warn, Audit]`. |
| `enforcement.reason` | `""` | Required in report mode. Printed by `NOTES.txt` and kept in an annotation. |

No other keys are accepted (`additionalProperties: false`). A string such as `null`, `true`, `123` or `1e3` stays a string in the rendered objects.

## What is rendered

- `ValidatingAdmissionPolicy/<release>-approved-images` with `failurePolicy: Fail`. It matches CREATE and UPDATE of `pods` and `pods/ephemeralcontainers`. Annotations carry the list revision, the mode and reason, both kind-only switches, the emergency images and the namespaces as JSON, and the number of images that only `previousImages` approves.
- `ValidatingAdmissionPolicyBinding/<release>-approved-images` with the namespace selector and the validation actions.

The policy has no `paramKind`, no `objectSelector`, no `namespaceSelector` and no `excludeResourceRules`. The revision is the first 12 characters of the SHA-256 of the sorted list joined by newlines; a refusal names it.

The `images-changed` condition lets a pod update that does not change an image (a label, for instance) through, so running pods that were admitted earlier can still be managed.

## Namespaces

`namespaces` in `values.yaml` lists only namespaces that a chart creates or uses. When a chart starts to use another one, add it there; when no chart uses one any more, remove it. The last step of a deploy fails when a covered namespace does not exist. `tools/scripts/image_policy.py check-upgrade` runs before a deploy changes anything. It refuses a list that lacks an image of a pod in the rendered platform or substrate chart, and names the image. The images that a controller chooses, such as the Postgres operator's, are not in a rendered pod; a unit test checks them. A deploy that renames a namespace changes the generated values file, and `check-upgrade` refuses an upgrade that would uncover a namespace that still exists.

## Status

`image_policy.py status` reads the cluster once and changes nothing. For a kind cluster, run `make image-policy-status`, with `CLUSTER_NAME=<name>` unless it is the default one. For any other cluster, call the script:

```sh
mise exec -- uv run --locked python tools/scripts/image_policy.py status --context <context> [--kubeconfig <file>]
```

`make` turns every exit status into 2. To get the exit status for a kind or disposable CI MicroShift cluster, call the script with `--kind`, the context `kind-<name>` (or `microshift-<name>`), and the kubeconfig `.cache/clusters/<name>/kubeconfig`.

It prints the mode and its reason, the list revision, the emergency images, the covered namespaces, and each problem on a line that starts with `PROBLEM:`. The mode is what the binding does, not what an annotation says: without `Deny` nothing is refused.

| Exit status | Meaning |
| --- | --- |
| 0 | The policy enforces, and there is no problem. |
| 1 | A problem: a pod in a covered namespace runs an image that is not approved; a Deployment, StatefulSet, DaemonSet or Job lacks pods, or a Job failed, because the policy refused its pods; a pod with one of the platform's own images runs outside the covered namespaces; the `review_by` date of an emergency image has passed; the policy, its list or its namespaces were changed by hand; or something could not be read. |
| 3 | Report mode, or the policy or its binding does not exist, or the binding names another policy. This policy refuses nothing. |
| 4 | `allowTagReferences` or `includeTestImages` is on, and `--kind` was not given. |

When several apply, 3 comes before 4, and 4 before 1. Exit status 2 is a usage error. A line about an unfinished deploy means that images of earlier versions are still approved. It does not change the exit status.

## Repairing a manual change

A `kubectl patch` or `kubectl edit` of a field that the chart sets takes the field away from Helm. The next upgrade then stops with a conflict, also with `--force-conflicts`. `wait-active` refuses a policy or a binding with any unexpected field.

- If only `validationActions` was changed, patch it to exactly `["Audit"]` and upgrade. Do not patch it back to `["Deny", "Audit"]`: Helm still does not own the field then.

  ```sh
  kubectl --context <context> patch validatingadmissionpolicybinding image-policy-approved-images \
    --type=merge -p '{"spec":{"validationActions":["Audit"]}}'
  ```

- For any other change, delete the policy and the binding and upgrade. This includes an added field, which an upgrade keeps or stops at, and a changed `approved` variable, which stops the deploy because it cannot read the live list. That deploy has no earlier list, so a pod of the running version that restarts before the deploy has finished is refused.

Nothing is enforced between the two commands of either repair, so run them together.

## Uninstalling

Uninstalling the release, or rolling back to a revision in report mode, ends enforcement in every namespace.

## Accepted limits

- Pods admitted before the policy, also pending ones, are not checked until they are replaced.
- Static pods run even if their mirror pod is refused. Node access (`oc debug node`, a hostPath to the kubelet's manifests or the runtime socket) bypasses admission.
- Images that `atelet` pulls for sandboxes are not pods. Images that a CSI driver pulls from volume attributes are not checked either; only native image volumes are.
- Only listed namespaces are covered. Deleting and recreating a listed one keeps coverage.
- `openshift-sandboxed-containers-operator` is not covered: OLM installs that operator.
- `local-path-storage` is outside the watched namespaces: the disposable CI MicroShift helper bootstraps `rancher/local-path-provisioner` there without adding `busybox` to `files/third-party-images.yaml`.
- Whoever can change the policy, its binding or the Helm release can switch it off. Uninstalling the release, or rolling back to a report-mode revision, ends enforcement.
- With `allowTagReferences` the list approves a name, not content. Kind and disposable CI MicroShift clusters only.
- `review_by` of an emergency image is a reminder; an expired entry is still admitted.
- The test pods ask for 10m CPU and 16Mi of memory, or for the minimum of the namespace's `LimitRange`. A quota without room for that is tried again for a minute and then stops the deploy. A `LimitRange` maximum below that, or a quota that needs other fields, stops it at once.
- `status` reads objects and sends no test pod, so it cannot notice an API server that does not evaluate policies; `wait-active` does. It takes the emergency images and the number of earlier images from annotations, and whoever can change the policy can change those too.
- `status` finds a refused pod through the event of its owner, which Kubernetes keeps for about an hour. The owner tries again and records a new one. A Job that has failed does not try again, so `status` names it only until its event expires. A pod that a program creates itself leaves no such event.
- The RBAC guard in `tests/unit/test_image_policy_chart.py` checks this repository's charts, not rights that already exist in the cluster. The vendor operator chart is outside it; its `rbac.create` is held false by a chart contract test.
