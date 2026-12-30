# ADR 016: Tokens for Services

## Status
Accepted. The admission rule and the frontend `token-guard` sidecar are in place in the full profile. No pod asks for a Temporal permission token yet, and Temporal does not check any. Until it does, [ADR 012](012-temporal-access.md) describes who can use it.

## Context
Whoever reaches Temporal's frontend can start, signal and stop every workflow. Temporal can check a signed token and read permissions from it, but something has to issue these tokens. They must expire within an hour, name their permissions, and be signed with a key that Temporal can check. No program may be able to give itself more than it was granted, and no password should be stored for it.

Kubernetes already issues signed, expiring tokens. A pod mounts one for the purpose (*audience*) that its manifest names. By default whoever may create a token for an account may choose any audience and a lifetime of years, so an audience proves nothing.

## Decision

### Kubernetes issues the tokens, and an admission rule decides who gets which
The permission is part of the audience: `<address>/<generation>/<Temporal namespace>:<role>`. A `ValidatingAdmissionPolicy` refuses every request for an audience with this address unless its lists name exactly this namespace, account and permission. It also refuses more than one audience and more than one hour. Admission sees every token request, also those of the kubelet and of a cluster administrator. If the rule cannot be evaluated, Kubernetes refuses the request.

There are two lists. Entries for pods are only issued to a node, for a pod on it. Entries for people are only issued to someone who is neither a node nor a ServiceAccount. A person with administrator rights therefore cannot take the workers' token by mistake, and a program that runs as a ServiceAccount cannot take the operator's, even if it may create tokens. Admission sees only the user whom a request acts as, so whoever may impersonate a person or a node counts as one.

### The permission sits in `aud`
This is unusual, and we found nobody else who does it. The audience is the only free text in a Kubernetes token that a requester chooses, and admission can check it. Temporal reads permissions from any claim that is a list, through a setting for the claim's name and one for a pattern, and `aud` is a list. The policy carries that pattern as an annotation, made from the same list of grants as the rule.

We tried the rule with Temporal 1.32.3 on OpenShift 5.1.0-rc.2 (Kubernetes 1.37.3). Exactly the granted calls worked. A rule of the same form had no gap while the API server restarted.

### The address keeps installations apart
All installations in a cluster share Kubernetes' signing key. The address contains the Service and the namespace, so a token for one Temporal does not fit another.

### The generation is random
Temporal never asks whether a token was withdrawn. What ends a token early is an audience that no longer fits, so the audience contains a generation. While the rule is missing, for example because someone deleted it, anyone who may create tokens or pods, in any namespace, could get some that live for years. With a plain counter they could also get them for the next numbers. The generation therefore has 32 random hexadecimal digits, which the chart makes anew whenever the number changes, up or down. An earlier number does not bring its digits back. Only someone who may write the Secret with the digits could prepare the next ones; the chart's README says what to do then.

Beside the operator's number the chart has one of its own, the epoch. A release can raise it to end the older tokens of every installation. The two are compared one by one, because in a sum one could cancel out the other.

### The rule covers Temporal's fallback
If the pattern is missing from Temporal's settings, Temporal silently reads `<namespace>:<role>` from the bare text. If the pattern does not compile or lacks one of its two groups, Temporal logs a warning and does the same. The rule therefore refuses every audience of that form in the whole cluster. This does not depend on the grants, so a Temporal namespace that is not in the values is covered too, unless its name contains a `/`. The chart refuses such a name, but Temporal would accept one. Covering it as well would refuse the audiences of a second installation. Four texts are exempt because OpenShell's logins carry them. The chart therefore refuses `sandbox` and `workspace` as `workers.temporalNamespace`, and nobody should create such a Temporal namespace by hand, because nothing prevents it.

### The rule belongs to the platform chart
It applies to the whole cluster, but its lists must match the accounts and the names of this Temporal exactly. In the same release they come from one place and are removed together. A chart of its own, like that of the image policy, would need a second copy of the names. There is no switch to turn the rule off. Only the kind profile renders none, because it runs Temporal's development server, which has no login.

### A native sidecar guards Temporal's frontend and fetches its keys
Temporal's frontend runs a native sidecar (`initContainers` with `restartPolicy: Always`), `python -m temporal_access.token_guard`, in the workers' image (`temporal.access.guard.pullPolicy: IfNotPresent` by default so a registry outage does not block Temporal). It runs under its own `<temporal>-guard` ServiceAccount, whose Role grants `create` on `serviceaccounts/token` for that one account only. Only the guard mounts the projected Kubernetes API token and cluster CA; the Temporal server container mounts only the shared `emptyDir` (`/run/temporal-token-keys`) read-only.

Once a minute (every 5 seconds before startup, after an HTTP 201, or after any failed check or key fetch), the guard probes the Kubernetes API server over HTTPS without following redirects:
1. It requests a token for itself with the unlisted audience `<address>/rule-check`. Only HTTP 403 naming both the expected policy and binding counts as active. HTTP 201 (rule missing or warn-only) drops the body unread, marks `/ready` and `/started` 503, and records that `temporal.access.generation` must be changed. Transient API outages keep the last known state (persisted beside `jwks.json`) so an API server outage never takes a running Temporal frontend down.
2. It fetches `/openid/v1/jwks` with its own token and replaces `jwks.json` atomically only when the response contains at least one usable RSA or P-256 key with a `kid`. Having the guard fetch the keys keeps `/openid/v1/jwks` private to authenticated ServiceAccounts, prevents an error page from emptying Temporal's key list, and bounds request timeouts.

Because Kubernetes NetworkPolicies filter post-DNAT endpoint addresses rather than the `kubernetes` Service ClusterIP, the frontend pod gets its own egress policy (`<fullname>-temporal-guard-netpol`) targeting `networkPolicy.kubeApiServer.cidrs` on `networkPolicy.kubeApiServer.port` (default TCP 6443).

## Rejected options
- **Temporal downloads the keys itself:** would require public key discovery, would replace a good key list with an empty one on an error page, and has no request timeout.
- **A one-shot init container instead of a native sidecar:** would not detect a rule removed after startup, and Kubernetes' restart backoff would turn a brief API outage into a long Temporal outage.
- **OpenBao or Keycloak:** a large server with its own storage, upgrades and attack surface, for a handful of callers.
- **An issuer of our own:** a signing key and security code that we would have to maintain ourselves.
- **Dex:** smaller, but it needs a stored password for each caller. It is the fallback if a cluster treats the rule differently, and the likely addition when machines without a person must log in from outside.
- **A permission derived from the account's name:** Temporal cannot look up a role for a name.
- **Digits computed from a seed and the number, as generation:** an earlier number would bring back its old value.

## Consequences
- **Positive:** No server to run, no password to store, and no key of our own.
- **Positive:** While the rule is active, an account can get only the permission on the list, whoever asks.
- **Negative:** The rule is what stands between the right to create tokens or pods, in any namespace, and every permission. Whoever may change admission policies can switch it off. That right equals cluster administration.
- **Negative:** A running `token-guard` notices a missing or warn-only rule within about two minutes (and blocks a new frontend from starting), and `deploy.sh` runs `tools/scripts/check-token-rule.sh` before and after each full-profile upgrade. A short gap between polls, a narrowed binding, or an edit undone before a deploy still shows only in the cluster's audit log.
- **Negative:** After every gap the operator has to restore the rule and then change the number, in two deploys.
- **Negative:** Whoever may create pods in the platform's namespace can act as every account there. Whoever may impersonate a person can get the operator's token.
- **Negative:** Other programs in the cluster cannot use audiences of the form `<name>:read`, `:write`, `:admin` or `:worker` when the name has no `/` or `:`, apart from OpenShell's four.
- **Negative:** An error in the rule could keep new pods in the whole cluster from starting. Its condition therefore reads nothing but the audiences, and the README has a command for an emergency.
- **Negative:** Whoever installs the chart needs the right to create cluster-wide admission policies.
- **Negative:** A stolen token works until it expires, for up to an hour, or until the number changes.
- **Negative:** Kubernetes checks the syntax of the rule, but not whether the fields of the token request that it names exist. Only the tests on a cluster show that.
