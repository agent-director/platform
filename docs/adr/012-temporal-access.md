# ADR 012: Access to Temporal

## Status
Accepted. The internal gRPC ports and the membership ports of Temporal's servers are encrypted and authenticated. The frontend's ports are not yet. The workers, the namespace Job and Temporal's own worker server call them in plaintext, and any pod that the network rules let through can use them without a certificate.

## Context
The full profile runs Temporal as four servers: frontend, history, matching and worker. Only the frontend can check who calls it. History (port 7234) and matching (port 7235) run every request they receive, and the membership ports (6933 to 6939) let a caller join the group of servers. Without encryption and client certificates, NetworkPolicies are the only protection of these ports. They do nothing in a cluster whose network plugin ignores them, and they do not limit `kubectl port-forward`.

Temporal reads its certificates from files. The membership layer can use the same certificates, but does so only with the dynamic setting `system.enableRingpopTLS`, which is off by default.

## Decision

### Two private certificate authorities
One CA is for traffic between Temporal's servers. Callers of the frontend get certificates from a second CA. A caller's certificate is therefore worthless on the internal ports. With one CA for both, a worker's certificate would open history and matching, which check nothing else.

This decision puts the first CA in place. It signs one certificate, named `temporal-internode`, which all four servers use both as server and as client. They trust each other completely and share a database password anyway, so one certificate each would add nothing. The internal gRPC ports and the membership ports require it.

### The chart makes the certificates
Helm creates the CA and the certificate at deploy time and keeps them on later deploys. They are valid for 10 years. The Secret's name ends in a hash of `temporal.tls.revision` and the name in the certificate. If there is no Secret with that name, or a key is missing in it, the chart makes everything anew. Raising the revision therefore renews the certificate, and is also how a leaked one is revoked. The chart cannot tell whether a stored key still fits its certificate.

### The CA's private key is not stored
It exists only while Helm renders. A renewal always brings a new CA, and nobody can later issue another certificate that the servers would accept. The price is that a renewal cannot overlap: servers with the old and the new CA refuse each other.

### Not OpenShift's service CA
The chart ignores `global.tls.useOcpServingCert` here. That CA issues server certificates only, and this needs client certificates. It also signs for every service of the cluster, so trusting it for clients would admit programs that have nothing to do with Temporal.

### A new pod cannot start with old settings
Temporal decides only at start whether it encrypts membership traffic, and it reads its certificates only at start. Helm changes ConfigMaps and Secrets before Deployments, but each node follows them through its own cache. While an older pod still uses an object, the node can hand a new pod an outdated copy without any error. A server could then run unencrypted, or with a replaced certificate, until its next restart, and its readiness check would not show it.

The two ConfigMaps are therefore immutable and named after their content, and the Secret's name changes with the revision. A new pod asks for a name that no node has an old copy of. It gets the right object, or waits and says so in its events. This does not hold for a certificate that changes under the same name: when someone deletes or damages the Secret, when a revision number is used again, or when the chart is rendered without cluster access. A server with an outdated certificate still encrypts and still asks for one.

### The old server stops first
Certificates are read only at start, so a hash of the public certificates in the pod template restarts the servers when they change. The Deployments use `RollingUpdate` with `maxSurge: 0` and `maxUnavailable: 1`. The default would start the new pod next to the old one and stop the old one as soon as the new one opens its port, whether or not it has joined the group. `Recreate` would say the same more plainly, but Kubernetes refuses to change an installed Deployment to it: the defaulted `rollingUpdate` fields stay behind and are forbidden with `Recreate`.

Temporal lists its servers in the database and counts a stopped one as running for up to 20 seconds. A new server that reads the list too early gets only addresses that refuse it. It retries them for `maxJoinDuration` (30 seconds) or longer before it reads the list again, and sometimes exits and is restarted. Kubernetes counts it as ready meanwhile, because its port is open. In rehearsed upgrades and renewals on one node, all servers were back after one to three minutes. A limit of 10 seconds was usually faster, but Temporal derives its start limit from the same setting, and its worker server then restarted every time.

A single replica is interrupted by any restart. This makes the interruption last until all four servers have the same certificate. With several replicas, old and new pods form two separate groups until the last old pod is gone. Workflow state is in PostgreSQL, so workflows wait and continue.

## Rejected options
- **cert-manager:** another component to install, upgrade and watch, for certificates that only four pods of one chart use.
- **Short-lived certificates, renewed at deploy:** an installation that nobody deploys for a while would stop working.
- **Live reload of the files (`refreshInterval`):** pods would pick up a new CA at different times. A restart is easier to reason about, and renewals are rare.
- **Encryption without client certificates:** the same rollout, but anyone who reaches history or matching could still use them.
- **A switch to turn this off:** the way back is the previous release's chart.

## Consequences
- **Positive:** Reaching the internal ports is no longer enough to use them, with or without enforced NetworkPolicies.
- **Negative:** The frontend still checks nobody, and it also serves Temporal's admin calls. Until it asks for certificates too, whoever reaches it controls Temporal without any Secret.
- **Negative:** The Secret `<temporal>-internode-tls-<hash>` is the most powerful one of Temporal. Whoever can read it and forward ports controls Temporal completely.
- **Negative:** Every deploy that changes the server pods interrupts Temporal, not only the first one and renewals. A step that finishes in that time can run again.
- **Negative:** With one replica per server, a deploy whose new servers cannot start leaves Temporal down until a later deploy succeeds, because the old servers have already stopped.
- **Negative:** A leaked certificate stays valid until someone raises the revision. Temporal only logs that the expiry date comes near.
- **Negative:** Helm's release history contains the servers' private key, of this and of earlier revisions, as it does for every password that the chart generates. Whoever can read those release Secrets has the key.
- **Negative:** Helm deletes the old ConfigMaps and Secret during the upgrade. An old pod that is moved to another node before it is replaced cannot start there.
- **Negative:** Tools that render the chart without cluster access make a new certificate, and so a restart, on every deploy.
