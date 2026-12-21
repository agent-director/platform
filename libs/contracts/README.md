# contracts

Shared Pydantic v2 models for Agent Director services, and the canonical schemas for toolkit definitions.

## Definition models

A toolkit describes its building blocks as YAML files, one per definition, in seven kinds:

| Directory | Model |
|-----------|-------|
| `integrations/` | `AuthoredIntegration` |
| `logical_models/` | `AuthoredLogicalModel` |
| `instruction_profiles/` | `AuthoredInstructionProfile` |
| `variants/` | `AuthoredVariant` |
| `agents/` | `AuthoredAgent` |
| `blocks/` | `AuthoredBlock` |
| `workflows/` | `AuthoredWorkflow` |

`contracts.DEFINITION_KINDS` maps each directory name to its model. Every file starts with `schema_version: 1`. An optional `requires.yaml` (`RequiresManifest`) lists definitions that a toolkit uses but does not define, by kind and slug:

```yaml
schema_version: 1
requires:
  logical_models: [platform-default]
```

Each model holds a subset of the platform's catalogue database columns. Columns the database manages itself (identifiers, owners, timestamps, versions, provenance) are never authored, and references between definitions use slugs rather than identifiers.

Version 1 is stable from the change that introduces it. Within version 1, no field, enum value or accepted document is removed or narrowed, and no limit is tightened. Adding an optional field is allowed; a validator or schema from before the addition rejects a file that uses the new field, so a toolkit that uses it needs the newer release. Anything else is a breaking change and creates `schemas/v2/`.

## Secret guard

Every definition model rejects:

- unknown fields;
- mapping keys that name a credential, matched case-insensitively against the whole key (`token`, `secret`, `password`, `api_key`, `authorization`, `cookie`, `headers`, `private_key` and similar) or ending in `_token`, `_secret`, `_password`, `_passwd`, `_api_key`, `_apikey`, `_private_key`, `_secret_key`, `_access_key` or `_credentials`. Keys such as `node_key` and `idempotency_key` are accepted;
- strings that are a URL with embedded credentials.

Authored definitions also reject any string value that looks like a well-known credential (GitHub, AWS, Slack and API tokens, private key headers).

Property names inside a block's `contract.inputs` and `contract.outputs` are JSON Schema property names, so they are not subject to the key rule. String values in those objects are still checked.

Limits of the guard:

- A URL with embedded credentials is detected only when the whole string is a URL. One inside a longer string, such as a `--dsn=<url>` argument, is accepted.
- The value scan covers values, not mapping keys.

Validation errors from these models omit the rejected input. A plain `pydantic.BaseModel` that wraps one of them still echoes input in its own errors.

## Endpoint URLs

`api_base` and transport `url` fields must be `https` URLs with a DNS host name, an optional port and an optional path. Plain `http`, IP address hosts, credentials and other schemes are rejected. The URL is kept exactly as written.

The path may hold printable ASCII characters other than the backslash. Spaces, control characters and all non-ASCII characters are rejected, so a non-ASCII path must be percent-encoded. This keeps the rule identical in every regular expression engine, including a database `CHECK`.

A host is treated as an IP address when its last label is a number, in decimal (`10.0.0.1`, `2130706433`, `127.1`) or hexadecimal (`0x7f000001`, `0x7f.1`), because operating systems resolve these forms as IPv4 addresses. Names such as `0x.org`, `3m.com` and `host-1` are accepted.

`contracts.ENDPOINT_URL_PATTERN` is the shape of a valid URL, to be used with a full match. `contracts.ENDPOINT_IP_HOST_PATTERN` matches, from the start of a URL, a host that is rejected as an IP address; a consumer that checks URLs outside Python applies both.

## Untrusted definitions

Definitions come from third parties. `command` and `inline_script` run only inside the Kata sandbox, never in platform processes. Length limits apply to every definition:

| Field | Limit |
|-------|-------|
| `inline_script`, `body`, `prompt_prefix` | 65536 characters |
| `command` | 64 elements of 4096 characters each |
| `description` | 2048 characters |

## Validator

```sh
python -P -m contracts.validate DIR [--format text|json]
```

Always pass `-P` (Python 3.11 or later). Without it, Python puts the current directory first on the import path, so a `yaml.py` or `contracts/` package in the toolkit being validated is imported in place of the installed one. That code then runs inside the validator and can decide the result.

`DIR` holds the kind directories and an optional `requires.yaml`. The validator is authoritative: it checks every file against the models, then checks that each cross-reference names a definition in the tree or one declared in `requires.yaml`. A slug that is declared external and also defined locally is an error. It exits 0 when the tree is valid, 1 when it is not and 2 for a usage error, printing one `path: message` line per error.

Beyond the field rules in the models, the validator enforces:

- a slug is unique within its kind;
- node keys are unique within a workflow, every edge joins existing node keys, and a workflow cannot contain itself directly. A cycle that runs through several workflows is not detected;
- every reference to another definition resolves, as described above. Each missing definition is reported once per file.

The validator treats files as untrusted:

- files over 1 MiB, symbolic links and anything other than regular `.yaml` files are rejected, as is any file or directory it does not expect. An entry it cannot inspect is reported as `cannot read`, and the rest of the tree is still checked;
- YAML aliases, explicit tags, duplicate keys, non-string keys, keys over 256 characters, unquoted dates, text containing NUL or lone surrogate characters, nesting deeper than 64 levels and documents with more than 50,000 values are rejected;
- plain scalars that YAML 1.1 and YAML 1.2 read differently are rejected. A boolean must be `true` or `false` (also `True`, `TRUE`, `False`, `FALSE`). An integer must be plain decimal with no leading zero, underscore, base prefix or colon, and a float must be plain decimal with an optional exponent, so `.nan` and `.inf` are refused, as is a float too large to represent, such as `1.0e+999`. Non-string scalars over 64 characters are refused too;
- rejected values are not echoed, but slugs, mapping keys and file names may appear in messages. Output is redacted, then shortened to 500 characters, then escaped, so escaping can make a line longer than 500 characters. When a location is too long, its start is replaced with `...` so the reason and the last key remain. At most 50 errors are listed per file, followed by one `and N more errors` line.

Quote strings that look like numbers, dates or booleans, for example `"0123"`, `"2026-01-01"` or `"yes"`, so every YAML reader keeps them as text.

## JSON Schema

```sh
python -m contracts.export_schemas [--out DIR] [--check]
```

This writes one JSON Schema (2020-12) per kind, plus `requires.json`, to `libs/contracts/schemas/v1`, relative to the current directory, by default. Output is deterministic; `--check` writes nothing and exits 1 if the directory differs from what the models produce. In an Nx workspace, `nx run contracts:export-schemas` regenerates the files.

The `$id` of each schema is `https://agent-director.github.io/platform/schemas/v1/<name>.json`, for example `block.json`. That address resolves only once the repository serves the schemas through GitHub Pages. Until then, point an editor at a local copy of the file with `# yaml-language-server: $schema=<path>`.

JSON Schema is a partial pre-check: it cannot express cross-file references, unique slugs, unique workflow node keys, edges that join existing nodes, a workflow that contains itself, the rule that an endpoint host is not an IP address, the secret guard or the value scan. Use `contracts.validate` for the authoritative result.
