# v0.0.1

Commit: `01f561ac4ab15d6a23a57976bba4dbcc423b9cbb`

## Images

| image | digest | tags | integration |
| --- | --- | --- | --- |
| `ateapi` | `sha256:c0db4103a53f269bf25bcddeed18895b3546f7831c8fa6c0eb3880df8cc1df35` | `0.0.1`, `1.0.1-platform.0.0.1` | exercised |
| `relay` | `sha256:682fbae20f3428bcec4c117c57bea18d438c4758d972909b41dbe22884e0d6b8` | `0.0.1` | not-exercised |
| `unified-api` | `sha256:f5f44f14002e23d79c57eee989a28beda8737031fb43a5b37b55ef3c95de9f1a` | `0.0.1` | exercised |

## Not exercised by the integration suite

- `relay` (placeholder)

## Verify

Resolve the commit from the ruleset-protected tag:

```sh
gh api repos/agent-director/platform/commits/tags/v0.0.1 --jq .sha
```

Verify the provenance attestation of an image, and check that the subject name in its output is `ghcr.io/agent-director/ateapi`:

```sh
gh attestation verify oci://ghcr.io/agent-director/ateapi@sha256:c0db4103a53f269bf25bcddeed18895b3546f7831c8fa6c0eb3880df8cc1df35 \
    --repo agent-director/platform \
    --signer-workflow agent-director/platform/.github/workflows/_build-scan-push.yml \
    --source-ref refs/heads/main \
    --deny-self-hosted-runners \
    --predicate-type https://slsa.dev/provenance/v1 \
    --format json
```

Verify the SBOM attestation of an image, and check that the subject name in its output is `ghcr.io/agent-director/ateapi`:

```sh
gh attestation verify oci://ghcr.io/agent-director/ateapi@sha256:c0db4103a53f269bf25bcddeed18895b3546f7831c8fa6c0eb3880df8cc1df35 \
    --repo agent-director/platform \
    --signer-workflow agent-director/platform/.github/workflows/_build-scan-push.yml \
    --source-ref refs/heads/main \
    --deny-self-hosted-runners \
    --predicate-type https://spdx.dev/Document/v2.3 \
    --format json
```

Verify the scan attestation of an image, and check that the subject name in its output is `ghcr.io/agent-director/ateapi`:

```sh
gh attestation verify oci://ghcr.io/agent-director/ateapi@sha256:c0db4103a53f269bf25bcddeed18895b3546f7831c8fa6c0eb3880df8cc1df35 \
    --repo agent-director/platform \
    --signer-workflow agent-director/platform/.github/workflows/_build-scan-push.yml \
    --source-ref refs/heads/main \
    --deny-self-hosted-runners \
    --predicate-type https://cosign.sigstore.dev/attestation/vuln/v1 \
    --format json
```

An attestation alone also passes for older `main` builds, so require the image's revision label to equal the commit above:

```sh
crane config --platform linux/amd64 ghcr.io/agent-director/ateapi@sha256:c0db4103a53f269bf25bcddeed18895b3546f7831c8fa6c0eb3880df8cc1df35 | jq -r '.config.Labels["org.opencontainers.image.revision"]'
```

## Changes

- `feat: adds a | b` (1111111)
- `fix: thanks @user for #1 and GH-2` (2222222)
- `fix: see https://example.com and www.example.com` (3333333)
- ```chore: [x](y) and ``double`` ticks``` (4444444)
- ``docs: `quoted` ::error::x`` (5555555)
