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

Required text must hold something. `name`, a deployment's `provider` and `upstream_model`, each of a block contract's `required_inputs`, an instruction profile's `body` and a variant's `prompt_prefix` need at least one character other than a space, tab, carriage return or line feed. A logical model needs at least one deployment and a workflow at least one node. A `command` (on a block or a stdio transport) needs at least one element, and its first element, the program, must not be blank; later elements may be empty. A block's `inline_script` and optional text fields may be empty, except an edge's `condition` (see "Conditions on edges"). Within one agent, an instruction profile may be attached once, a tool list may not repeat a reference, `variants` may not repeat a slug, and the names in a block's `integrations` are unique (see "Integrations a block requires"). A block contract's `required_inputs` may not repeat a name. These rules apply to the shared definition models as well as the authored ones. An agent's instruction profile `priority` is an integer from -2147483648 to 2147483647.

Each model holds a subset of the platform's catalogue database columns. Columns the database manages itself (identifiers, owners, timestamps, versions, provenance) are never authored, and references between definitions use slugs rather than identifiers.

The promise for version 1 starts at the platform's first `v*` release. Until then, version 1 may change in place, and a commit that does so is marked as breaking. From that release on, within version 1, no field or enum value is removed, no rule or limit is tightened, and a document that is accepted stays accepted. Adding an optional field or an enum value, and relaxing a rule or a limit, are allowed. A validator or schema from before such a change rejects a file that depends on it, so a toolkit that uses it needs the newer release. Anything else is a breaking change and creates `schemas/v2/`, with one exception: the scan for credential-shaped values may learn new token formats within version 1.

Apart from the checks that apply to every string, version 1 limits only the length of a block's `workspace_mode`. The platform defines what it means, so a value that passes validation can still be refused when the definition is used.

### Integrations a block requires

An entry of a block's `integrations` is a slug or an object:

```yaml
integrations:
  - slack                  # name: slack, integration: slack, access: read
  - name: work-tracker
    integration: jira
    access: change
  - name: home-tracker
    integration: jira
```

- `name` is the block's own name for the requirement. A project meets it with the integration it binds under that name. Names are unique within the block, and `platform` is reserved for tools the platform provides. One integration may be required several times under different names.
- `integration` is the slug of the integration, defined in the toolkit or declared in `requires.yaml`. It cannot be `platform` either.
- `access` is `read` (the default) or `change`. `read` covers the tools that only read, or that change nothing but the workspace. `change` also covers the tools that change something outside it.

The models always hold the object form (`IntegrationRequirement`), whichever form the file uses. JSON Schema cannot express unique names: the exported schema only refuses two equal entries, and the validator checks the names.

### The provider of an integration

`provider` names the outside service whose account the tool signs in with, such as `slack`. It has the shape of a slug and no fixed list of values, so a toolkit can add a service. Leave it out for a tool that needs no account. Only a `platform_mcp` integration may set it, with either transport: a tool in the sandbox never gets an account or a credential. The account's provider must be exactly the same text, so toolkits that write `github` and `github-com` cannot share an account. Once the platform has stored a provider for an integration, a later version of the toolkit cannot change or remove it: a tool with a wrong one needs a new integration. A later version can add a provider, but then every project that has bound the tool has to give it an account and a credential.

### Conditions on edges

An edge's `condition` decides whether the edge is followed once the step it comes from has finished:

```yaml
edges:
  - from: review
    to: merge
    condition: output.verdict == 'approve'
  - from: review
    to: report-failure
    condition: status == 'failed'
```

| Part | What it may be |
|------|----------------|
| `status` | `'succeeded'` or `'failed'`, compared with `==` or `!=` |
| `output.<name>` | a field of the step's output. Names can be chained: `output.tests.passed` |
| `output['<name>']` | the same, for a name that starts with a digit, holds anything other than ASCII letters (`a` to `z`, `A` to `Z`), digits and `_`, such as `output['run-tests'].ok`, or is `true`, `false`, `null` or `in` |
| `==`, `!=`, `<`, `<=`, `>`, `>=` | compare a field, on the left, with one fixed value: text in single or double quotes, an integer, a decimal such as `0.5`, `true`, `false` or `null` |
| `&&` (and), `\|\|` (or), `!` (not), `( )` | combine comparisons. `!` binds first, then `&&`, then `\|\|`, so `a \|\| b && c` means `a \|\| (b && c)` |

- An edge without a condition is followed when the step succeeded. A condition that does not name `status` is also followed only then, so `output.verdict != 'approve'` does not catch a failed step.
- Each edge is decided on its own, so several edges that leave one step can all be followed.
- A field without a comparison, such as `output.ok`, must hold `true` or `false`. Anything else, a missing field included, is an error when the condition is evaluated.
- A missing field equals `null` and nothing else. The validator does not check that the step has such a field, so a misspelled name counts as missing.
- Values of different types are never equal: `true` is not `1`, and `1` is not `'1'`. An integer and a decimal are both numbers, so `1` equals `1.0`. Case matters in text: `'Approve'` is not `'approve'`. A list or an object equals none of the fixed values. A condition cannot look into a list: there is no `output.items[0]`, and any name after a list is a missing field.
- `<`, `<=`, `>` and `>=` compare numbers with numbers, and text with text character by character, so `'10'` is less than `'9'`. Any other pair, a missing field included, is an error when the condition is evaluated.
- An error does not count when another part of `&&` or `||`, before or after it, decides the result. So check a field that may be missing in the same condition: `output.score != null && output.score > 5`.
- To negate a comparison, put it in parentheses: `!(output.verdict == 'approve')`. `!output.verdict == 'approve'` is refused, because `!` belongs only to the field right after it. For the same reason `!output.ok == true` means the same as `!output.ok`.
- These conditions can never work and are refused: `status` compared with any other text, `status` on its own, and an order against `true`, `false` or `null`.
- Spaces, tabs and line breaks may stand between the parts. Text stands on one line and holds no backslash, tab or invisible character, so that nothing hidden decides a comparison. This also refuses some emoji, which contain invisible characters, and characters that the validator's Python does not know yet. The same holds for a name in brackets. An integer fits in 64 bits, and a number has no leading zero and no exponent.
- A condition has at most 4096 characters, 64 comparisons (a field on its own counts as one) and 16 levels of parentheses. An empty condition (`condition: ''`) is refused. In YAML, `condition:` with nothing or only a comment after it is the same as leaving the field out.

The language is a small part of [CEL](https://cel.dev). Functions, arithmetic, lists, `in`, and comparing two fields are refused. The validator names the position of a mistake, counted in characters from 1, unless the condition is too long. It never repeats the condition.

In YAML, put a condition that starts with `!`, or holds ` #` or `: `, in double quotes, and use single quotes inside it: `condition: "!(output.verdict == 'approve')"`. Do the same for every condition of an edge written on one line with `{ }`.

`contracts.conditions` holds the parser (`parse`), `evaluate`, and `applies`, which also covers an edge without a condition. They raise `ConditionError`. The validator and the database write path use `parse`. Nothing calls `evaluate` or `applies` yet: the platform does not run workflows from these definitions so far.

## Secret guard

Every definition model rejects:

- unknown fields;
- mapping keys that name a credential, matched case-insensitively against the whole key (`token`, `secret`, `password`, `api_key`, `authorization`, `cookie`, `headers`, `private_key`, `credential`, `bearer`, `passphrase` and similar) or ending in `_token`, `_secret`, `_password`, `_passwd`, `_api_key`, `_apikey`, `_private_key`, `_secret_key`, `_access_key`, `_credential`, `_credentials` or `_passphrase`. Hyphens and camelCase count as underscores, so `x-api-key` and `clientSecret` are rejected too. Keys such as `node_key` and `idempotency_key` are accepted;
- strings that are a URL with embedded credentials.

Every `DefinitionModel`, authored or not, also rejects any string value that looks like a well-known credential (GitHub, AWS, Slack and API tokens, private key headers), and any string or mapping key that contains a NUL or a lone surrogate character. Only the credential scan can be switched off with `__value_scan__`.

Free-form JSON values (`extra_body`, `parameter_overrides` and a block's `contract.inputs` and `contract.outputs`) must hold finite numbers: NaN and infinity cannot be stored as JSON.

Property names inside a block's `contract.inputs` and `contract.outputs`, and inside the schemas of a `DiscoveredTool`, are JSON Schema property names, so they are not subject to the key rule. String values in those objects are still checked. Their contents are not checked as JSON Schema: they only have to be JSON objects with finite numbers, and those of a tool also have the limits [below](#what-is-kept-of-a-tool). A model lists fields with free property names in `__free_key_fields__`.

Limits of the guard:

- A URL with embedded credentials is detected only when the whole string is a URL. One inside a longer string, such as a `--dsn=<url>` argument, is accepted.
- The value scan covers values, not mapping keys.
- The key rule knows the names above and no others. A credential under another name, such as `HTTPAuthorization`, is accepted unless the value scan recognises its value.

Validation errors from these models omit the rejected input. A plain `pydantic.BaseModel` that wraps one of them still echoes input in its own errors, and `ValidationError.errors()` includes input unless it is called with `include_input=False`.

## Using the models from Python

`contracts.GuardedModel` is the base for models that must never carry credentials. It forbids unknown fields, rejects secret-like keys and URL userinfo at any depth, and hides rejected input from validation errors.

`contracts.DefinitionModel` extends it with a check that no string or mapping key holds a NUL or lone surrogate, and the value scan, a check of every string value for credential-shaped tokens. The scan runs once, over the whole tree, when the outermost `DefinitionModel` in a validation finishes, so nested definition models do not scan again. A subclass can set `__value_scan__ = False` to skip the credential scan, for example for data that is read back from a store; the outermost model decides for everything beneath it. The key rule, URL rule, character check and length limits still apply. A `DefinitionModel` held inside a plain `pydantic.BaseModel` is its own outermost model and scans. A definition that a validator validates separately, and text a subclass validator adds after field validation, are not scanned.

`contracts.is_forbidden_key(key)` applies the key rule to one string, and `contracts.scan_secret_values(value)` runs the value scan over any object, raising `ValueError` with the location. `contracts.JsonPassthrough` types a JSON object that is kept unchanged but still screened for credential keys, URL userinfo and non-finite numbers. `contracts.enums` holds the enum values used by the models: `BlockKind`, `InstructionCategory`, `IntegrationAccess`, `IntegrationKind`, `TransportKind` and `WorkflowNodeKind`. It also holds `RepoSurface`, the surfaces that the repository scan reports.

Dumping an authored workflow with `model_dump()` writes an edge's source as `from`, as in a file, so the dump validates again. Python code can still build an edge with `from_`.

## Endpoint URLs

`api_base` and transport `url` fields must be `https` URLs with a DNS host name, an optional port from 1 to 65535 without leading zeros, and an optional path. Plain `http`, IP address hosts, credentials, query strings, fragments and other schemes are rejected. The URL is kept exactly as written.

The path may hold printable ASCII characters other than the backslash, `?` and `#`. Spaces, control characters and all non-ASCII characters are rejected, so a non-ASCII path must be percent-encoded. This keeps the rule identical in every regular expression engine, including a database `CHECK`.

A host is treated as an IP address when its last label is a number, in decimal (`10.0.0.1`, `2130706433`, `127.1`) or hexadecimal (`0x7f000001`, `0x7f.1`), because operating systems resolve these forms as IPv4 addresses. Names such as `0x.org`, `3m.com` and `host-1` are accepted.

`contracts.ENDPOINT_URL_PATTERN` is the shape of a valid URL, to be used with a full match. `contracts.ENDPOINT_IP_HOST_PATTERN` matches, from the start of a URL, a host that is rejected as an IP address; a consumer that checks URLs outside Python applies both.

### Query parameters

A URL may not carry a query string, because one often holds a credential (`?api_key=...`) that would then be stored and logged as part of the address. List the parameters in `query_params` instead, where each name can be checked. A deployment has the field next to `api_base`, and an `http` transport next to `url`:

```yaml
deployments:
  - provider: azure
    upstream_model: example-large
    api_base: https://example.openai.azure.com/openai
    query_params:
      api-version: "2026-01-01"
```

Names and values are stored unencoded. The caller that makes the request percent-encodes each pair and appends them to the URL. Values must be strings, so a date or a number needs quotes.

Names that the key rule rejects are refused here, and so are `key`, `code`, `sig`, `signature` and `subscription_key`, in any mix of case, hyphens and underscores, and names ending in `_sig`, `_signature` or `_subscription_key`, such as `X-Amz-Signature`. Several hosted services take a key under these names. Those names stay allowed in other mappings, such as `extra_body`. Values are checked like every other string. A deployment may set `query_params` only together with `api_base`, and a `stdio` transport may not set any.

## Tool references and images

An agent names each tool it may call as `<integration>/<tool>@<major>`, for example `toolkit-core-fs/read_file@1`. All three parts are required:

- the first part is the integration's own slug, never the name of a block's requirement or of a project's binding, and it must not be shaped like a registered id. The reference does not say which binding is used;
- the tool is letters, digits, `_`, `.` and `-`, in either case;
- the major version is a whole number from 1, with no leading zero.

`platform/<tool>@<major>` names a tool the platform provides. No such tool exists yet, and the validator does not report an unknown one. The slug `platform` is reserved for these tools: no integration definition may use it, no block may require it, and `requires.yaml` cannot declare it as an integration. It stays allowed for the other kinds.

The validator resolves only the integration. It must be defined in the tree or declared in `requires.yaml`, except for `platform`. It does not check that the integration has the tool, or that the major version exists. One tool in two major versions is two references and is allowed; an exact repeat is not.

`contracts.parse_tool_ref(ref)` is the only parser. It returns a `contracts.ToolRefParts` of `source`, `tool` and the integer `major`, and raises `ValueError` for any other text. Its messages are fixed text and never repeat the reference. Compare `source` with `contracts.definitions.BUILTIN_TOOL_SOURCE` exactly, without changing case. Do not split a reference by hand, and do not use a tool name as a path or a URL segment.

A `stdio` transport may set `image`, the container image that holds its `command`, as a registry host and path without a port, tag or digest. The name is lowercase, and the host holds a dot, so `localhost/tool` and `library/nginx` are refused. An `http` transport does not set it. A dump leaves an unset `image` out. A definition is committed before its image is built, so a digest cannot be written in it. The name alone pins no version. The image is a claim, not proof of what the image holds: the grammar does not limit which registry it names, and accepts an IPv4 address as the host, so a consumer compares the name exactly with the publishers it trusts before it pulls anything.

`contracts.definitions.TOOL_REF_PATTERN` and `IMAGE_REPOSITORY_PATTERN` are anchored with `^` and `$`. A Python caller uses `re.fullmatch`, because `$` also matches before a final newline.

## Tool versions

Every tool of a toolkit's MCP server has a version of its own, `MAJOR.MINOR.PATCH`, which starts at `1.0.0` or higher. A tool reference names the major version, so an agent keeps working until a change that could break it.

`contracts.compare(old, new)` classifies a change, and `contracts.check_version(baseline, tool)` raises `ValueError` when the version is too low:

| What changed | `Change` | Smallest allowed version after 1.2.3 |
|--------------|----------|--------------------------------------|
| Nothing | `identical` | 1.2.3 |
| Only the title, the description, the annotations or descriptive keywords in a schema (`title`, `description`, `examples`, `$comment`) | `text` | 1.2.4 |
| The input schema has new optional top-level properties, with or without `text` changes | `compatible` | 1.3.0 |
| Anything else, including every other change to the output schema | `breaking` | 2.0.0 |

After an earlier release, a higher version than needed is always accepted. Versions that pass from release to release also pass when releases are skipped.

`contracts.version_problems(tools, earlier, beside)` compares the tools of one release with the other releases of the toolkit and returns one line for each version that does not fit. History decides how a release counts, not its number:

- `earlier` are the releases in the history of the commit. A tool needs a version that is allowed after each of them. A tag counts even if its own check failed, because Git cannot tell whether something was published for it.
- `beside` are releases that are neither in the history nor built on the commit, such as those of other branches. One of the two orders has to be allowed. A fix such as 1.0.1 passes beside 2.0.0, and 2.0.0 still passes when its check is repeated afterwards.

A line names a release that is in the way, and the smallest version that fits both groups. A higher one can clash with another release of `beside`; the check of the next release tag says so.

`contracts.later_problems(tools, later)` is for releases that are built on the commit. Their tools need a version that is allowed after the ones of this commit, as in their own check, which has this commit in its history. A higher version here cannot help, so a line names none. If a change was made and taken back together with its version, only one of the two commits can be released. After the first one, the other needs a new commit with a higher version.

The verdict on two releases is therefore the same whichever of them is checked. Only a release that gives no more than a note, as described below, is an exception.

`compatible` is proven, never guessed. A new property is `breaking` when it is required, when the old schema does not say `additionalProperties: false` (a caller may already send that name and mean something else), when the old schema has `patternProperties` or a `$ref` at its top level, or when the new property holds a reference or an anchor, as one with a recursive type does. When either schema refers to anything but one of its own `$defs` or `definitions`, every change is `breaking`.

**The rules see only what a server says about a tool.** A tool that behaves differently behind the same description and schema counts as `identical`. A tool that is removed or renamed is not reported either, although every agent that names it stops working.

### What is kept of a tool

`contracts.tools_from_mcp(raw)` reads the list that a server returns into `DiscoveredTool` models. It also returns, for each tool, the known fields that are not kept, such as `icons`. It reports every refused tool at once, one line each, in a `ToolListError`. The lines can hold names from the list: escape them before printing. It refuses:

- a tool without a version, which FastMCP writes to `_meta.fastmcp.version`, and a server that keeps an older version of a tool behind the listed one. The second rule catches honest mistakes only, because a server can leave the older version out;
- a name that is not 1 to 128 letters, digits, `_`, `.` or `-`, which MCP only recommends, and a repeated name;
- an unknown field, a value shaped like a credential and more than 256 tools;
- a title over 256 characters, a description over 16,384 characters, and a schema or annotations over 65,536 bytes in canonical form or 48 levels deep.

`contracts.fingerprint(tool)` is the SHA-256 of all fields except the version, in the form that `contracts.tools.canonical_json` writes: sorted keys, no spaces, and whole numbers without a fraction. The form is the same after the value was stored as PostgreSQL `jsonb`. `contracts.tools.canonical_json` and `contracts.tools.parse_json` are not re-exported at the top level of `contracts`, so they cannot be confused with RFC 8785 `contracts.canonical_jcs` and `contracts.parse_jcs_json`. `contracts.has_hidden_characters(tool)` finds characters that a reader cannot see. Annotations such as `readOnlyHint` are claims of the server and decide nothing.

`contracts.discover.list_tools(launch, timeout=...)` starts a server and asks it for its tools. It limits the time and the size of the output, and never repeats the server's text in an error. The time limit does not interrupt `launch` or its cleanup, so commands in them need a limit of their own. It ends the server's process group and runs the cleanup of `launch` however the call ends, Ctrl-C included. A container that the command starts is not in that group, so the cleanup has to remove it. A process that leaves the group on purpose can survive, and so does everything when a signal ends Python itself: a program that calls it turns SIGTERM and SIGHUP into an exception, as the command below does.

`contracts.ToolkitLock` is the record of one checked release: repository, tag, commit, `platform_commit` (the platform commit whose comparison rules checked the release), and for each integration its definition, image digest, tools, scan time and publisher. A verified publisher's `signer_workflow` must belong to `source.repository`, and an exception's `reason` must contain visible text. It holds no fingerprints, so that a file cannot claim one. `contracts.same_content` compares two records of an integration and leaves out times, publisher and `platform_commit`.

### The `tool_list` command

```sh
python -P -m contracts.tool_list write FILE -- COMMAND...
python -P -m contracts.tool_list check FILE [--baseline OLD]... [--beside OTHER]... [--later NEW]... [--later-note NEW]... -- COMMAND...
```

`COMMAND` starts the server over stdio, without a shell and with the environment of the caller, so run it only for a server you trust to run on this machine. `write` stores the list in `FILE`. Characters that a reader cannot see are written as escapes, so a review of the file shows them. `check` compares the server with `FILE`, and with the lists of other releases by the rules above: `--baseline` for each one in the history, `--later` for each one built on the commit and `--beside` for each other one, in any order. `--later-note` compares like `--later`, but if the release does not fit or its list cannot be read, a note says so and the check passes. A tool that was removed and comes back is held to its last version. The command exits 0 when all is well, 1 with one line for each problem, 2 for a usage error, and 128 plus the number of a signal that ends it. Repositories made from the toolkit template run it through `make snapshot-tools` and `make check-tools`.

A toolkit can switch its CI off or change it, so a passed check there proves nothing to others. `contracts.tool_list.conformance_problems` is the whole check as a function of the lists alone. With the tools of an image and the Git history of the repository, anyone can repeat it. Read each file with `contracts.read_tool_list`, which refuses what the command refuses, such as a repeated name or a repeated key. Choose the releases as `make check-tools` does:

- A release is a tag `vMAJOR.MINOR.PATCH` whose commit holds `tools.json`. Other tags do not count. If the checked commit has several release tags, its number is the highest one. Each tag of another commit is a release of its own.
- `earlier` is every release in the history of the checked commit, its own tags included.
- `later` is every release with a lower number that is built on the commit, and `beside` every release that is neither in the history nor built on it. Both are empty for a commit without a release tag.
- A release with a higher number that is built on the commit does not count, because it normally came afterwards, and a mistake in it must not count against this one. `make check-tools` compares with it for a note only.

Git does not say when a tag was made or what was published for it. A check that passed can therefore fail when it is repeated, if the commit itself got its first release tag or a higher one, or if one of these was tagged in between: a release of another branch that clashes with this one, an old commit in its history, or a release with a lower number that is built on it. A tag for which nothing was published can be deleted.

A caller that keeps a record of the releases it accepted can do better:

- It checks a new release against the tags, as above, and against every accepted release, also when its tag is gone or names another commit now. The recorded commit decides the group. Fetch it by its id first: a commit that cannot be found belongs in `beside`.
- An accepted release that is built on the commit belongs in `later`, whatever its number.
- A tag that was refused and for which nothing was published can be left out.
- To repeat the check of an accepted release, it compares with the other accepted releases alone, in all three groups, also when the release has no tag any more. Tags that were added or moved since then do not change the answer.

## Untrusted definitions

Definitions come from third parties. The `command` and `inline_script` of a block, and the `command` of a `sandbox_mcp` integration, run inside the Kata sandbox, never in platform processes. The `command` of a `platform_mcp` integration runs on the platform. An edge's `condition` is read by the platform's own parser and can only compare values. A check of a release may also start the `command` of an integration once, in a container without network, so it must start without network or credentials. These fields have a length limit, counted in characters rather than bytes, in every definition:

| Field | Limit |
|-------|-------|
| `slug`, an integration's `provider`, a workflow node's `key`, and every reference to one | 63 characters |
| `name`, a deployment's `provider`, `upstream_model`, `workspace_mode` | 256 characters |
| each entry of `required_inputs` | 256 characters |
| a tool reference | 63 characters for the integration, 128 for the tool, a major version up to 999999 |
| `image` | 255 characters |
| `description` | 2048 characters |
| an edge's `condition` | 4096 characters |
| `body`, `prompt_prefix`, `inline_script`, `override_instructions` | 65536 characters |
| `command` | 64 elements of 4096 characters each |
| `query_params` | 64 entries, names of 256 characters, values of 2048 characters |

The models set no limit on the length of an endpoint URL, on the contents of `extra_body`, `parameter_overrides`, `inputs` and `outputs`, or on the number of items in any list other than `command`. A definition file is also bound by the validator's limits below.

## Validator

```sh
python -P -m contracts.validate DIR [--format text|json]
```

Always pass `-P` (Python 3.11 or later). Without it, Python puts the current directory first on the import path, so a `yaml.py` or `contracts/` package in the toolkit being validated is imported in place of the installed one. That code then runs inside the validator and can decide the result.

`DIR` holds the kind directories and an optional `requires.yaml`. The validator is authoritative: it checks every file against the models, then checks that each cross-reference names a definition in the tree or one declared in `requires.yaml`. A slug that is declared external and also defined locally is an error. References are checked only once every file is valid on its own, so fixing the first errors can reveal more. It exits 0 when the tree is valid, 1 when it is not and 2 for a usage error (including an empty `DIR`), printing one `path: message` line per error.

Beyond the field rules in the models, the validator enforces:

- a slug is unique within its kind;
- node keys are unique within a workflow, every edge joins existing node keys, and a workflow cannot contain itself directly. A cycle that runs through several workflows is not detected;
- every reference to another definition resolves, as described above. Each missing definition is reported once per file;
- the integration of a tool reference resolves, except for `platform`.

The validator treats files as untrusted:

- files over 1 MiB, symbolic links and anything other than regular `.yaml` files are rejected, as is any file or directory it does not expect. An entry it cannot inspect is reported as `cannot read`, and the rest of the tree is still checked;
- YAML aliases, explicit tags, duplicate keys, non-string keys, keys over 256 characters, unquoted dates, text containing NUL or lone surrogate characters (an escaped surrogate pair, as JSON writes an emoji, counts as the one character it stands for), nesting deeper than 64 levels and documents with more than 50,000 keys, values and collections in total are rejected;
- plain scalars that YAML 1.1 and YAML 1.2 read differently are rejected. A boolean must be `true` or `false` (also `True`, `TRUE`, `False`, `FALSE`); unquoted `y`, `Y`, `n` and `N` are refused. An integer must be plain decimal with no leading zero, underscore, base prefix or colon, and a float must be plain decimal with a decimal point, such as `2.5`, `.5` or `5.`. An exponent is accepted only after a point and with a sign (`2.5e+3`, `2.5e-3`), so `1e5`, `1e-3`, `1.0e5` and `-.5` are refused. `.nan` and `.inf` are refused, as is a float too large to represent, such as `1.0e+999`. Text that is not a number but reads as one in YAML 1.2 (`1e5`, `0o17`, `08`) is refused unquoted as well, as a value or as a key. Non-string scalars over 64 characters are refused too;
- rejected values are not echoed, but slugs, mapping keys and file names may appear in messages. Output is redacted, then shortened to 500 characters, then escaped, so escaping can make a line longer than 500 characters. When a location is too long, its start is replaced with `...` so the reason and the last key remain. At most 50 errors are listed per file, followed by one `and N more errors` line.

Quote strings that look like numbers, dates or booleans, for example `"0123"`, `"2026-01-01"`, `"yes"` or `"y"`, so every YAML reader keeps them as text. A program that writes definition files must quote every string: `yaml.safe_dump` leaves text such as `1e5` or `08` unquoted, and the validator refuses the result. Its `default_style='"'` option does not help, because it also quotes numbers and marks them with explicit tags, which are refused. JSON is accepted as YAML and quotes every string, so `json.dumps` output works with its default options or with spaces as `indent`, except for a number written with an exponent and no decimal point, such as `1e-05`, and for a key that takes up more than 1,024 characters in the file.

## JSON Schema

```sh
python -m contracts.export_schemas [--out DIR] [--check]
```

This writes one JSON Schema (2020-12) per kind, plus `requires.json`, to `libs/contracts/schemas/v1`, relative to the current directory, by default. Output is deterministic; `--check` writes nothing and exits 1 if the directory differs from what the models produce. In an Nx workspace, `nx run contracts:export-schemas` regenerates the files.

The `$id` of each schema is `https://agent-director.github.io/platform/schemas/v1/<name>.json`, for example `block.json`. That address resolves only once the repository serves the schemas through GitHub Pages. Until then, point an editor at a local copy of the file with `# yaml-language-server: $schema=<path>`.

The endpoint URL fields export both the URL shape (`pattern`) and the IP address rule (`not`). Names, length limits, non-empty collections and the `priority` range are exported as `pattern`, `maxLength`, `minItems`, `minimum` and `maximum`. The limits of `query_params`, and the rules on when it may be set, are exported too, but not the credential names it refuses.

The tool reference and `image` shapes are exported as `pattern`, with `uniqueItems` on a tool list, an `http` transport must leave `image` null, and only a `platform_mcp` integration may set `provider`. The name `platform` is refused through `not` as the slug of an integration and as the name and the integration of a block's requirement. The schema does not express that `requires.yaml` cannot declare `platform` as an integration, or that a slug, an integration's `provider` and the integration of a tool reference must not look like a registered id. A JSON Schema validator that matches with Python's `re` module, such as `jsonschema`, also accepts a final newline after text that matches an anchored `pattern`, which the models refuse.

JSON Schema is a partial pre-check: the exported schemas do not express cross-file references, unique slugs, an instruction profile attached twice to one agent, unique workflow node keys, edges that join existing nodes, a workflow that contains itself, the grammar of an edge's `condition`, the secret guard or the value scan. Use `contracts.validate` for the authoritative result.

## Run events

A run records an event when it or one of its steps starts, ends or is skipped, when it pauses or a pause ends, and after each turn of an agent. A run that ends also ends its open pauses: `run.killed`, and `run.failed` after a restore, stand for all of them. The database write path (`agent_director_db.run_store` and ORM writes) and the records import validate every event row against these models. The names below, `RunEventRecord`, and `scrub_message`, which removes known forms of credentials from text, are imported from `contracts.run_events` and `contracts.run_types`, not from `contracts`.

The event type is stored beside the payload and is not part of it. `RUN_EVENT_PAYLOADS` maps each `RunEventType` to its payload model. To write an event, store `payload.model_dump(mode="json", exclude_none=True)`. To read one, validate the stored payload with the model of its type.

| Type | Payload fields |
|------|----------------|
| `run.started` | `definitions`: up to 350 of `{kind, slug, id, version}`, the definitions that the run resolved before it started; `request_mac` |
| `run.refused` | `error`; `fields`, the request fields that could not be resolved (`task_id`, `parent_run_id`), set exactly when the code is `invalid_reference`; `request_mac` |
| `run.cancelled` | `request_mac` |
| `run.failed` | `error`; `request_mac` |
| `run.paused` | `pause_id`, `kind`; `prompt_ref`, the encrypted prompt |
| `run.resumed` | `pause_id`, `kind`, `verdict`, which must be one that this kind allows; `answer_ref`, the encrypted answer |
| `run.pause_expired`, `run.pause_cancelled` | `pause_id`, `kind` |
| `run.killed` | `error`, always with the code `killed`; its `nodes` are the steps that were running, at most the first 20 |
| `run.succeeded`, `step.started`, `step.skipped` | none |
| `step.succeeded` | `attempts`, `output_bytes` |
| `step.failed` | `attempts`, `output_bytes`, `error` |
| `turn.finished` | `turn` (1 or more), `tool_calls` |

`error` holds a [code](#error-codes) and [a few typed fields](#what-an-error-may-hold), none of them free text. The path of the step that an event is about is stored in the event's own node key. In a payload, only `error.nodes` holds paths of steps.

`prompt_ref` and `answer_ref` are optional. Each is an `ObjectRef` whose key must be a run object key (`runs/<run id>/...`). A payload does not know its run, so the check of the database row refuses the key of another run. The `size` and `mac` of an object can tell short or equal answers apart, so whoever stores a prompt or an answer pads the object and puts the id of the pause into it ([ADR 019](../../docs/adr/019-durable-pause-resume.md)). [Pauses](#pauses) describes the kinds and verdicts.

`request_mac` is the keyed fingerprint of the request to start the run. Only the first event of a run carries it, and that event can be any of `run.started`, `run.refused`, `run.cancelled` or `run.failed`, because a run can end before it starts. It is missing when the run was closed from outside before it recorded anything. A payload does not know its position, so the code that writes the event decides. It is `<key id>:<64 lowercase hex digits>`, and the key id is 1 to 64 letters, digits, `.`, `_` or `-`.

`run.started` lists at most 350 definitions (`MAX_RUN_DEFINITIONS`). With the longest names, that fills about 61,000 of the 65,536 bytes that a payload in the table may take.

Every payload model forbids unknown fields and credential-like field names, as the definition models do, and refuses an unknown error code, so a reader on an older release cannot read an event that has a newer field or code. Later changes may only add event types, optional fields and error codes.

These models describe the stored form. An API response defines its own models and leaves out `request_mac`.

### Error codes

| Code | Meaning |
|------|---------|
| `no_executor` | Nothing can run one of the workflow's block kinds |
| `not_bound` | The project may not use a definition that the workflow needs |
| `definition_changed` | The workflow is no longer at the requested version |
| `invalid_reference` | The task or parent run is missing or belongs to another project |
| `cycle` | The workflow's edges form a loop |
| `too_large` | The workflow has too many steps, edges or definitions |
| `too_deep` | Workflows are nested too deeply |
| `project_archived` | The project is archived |
| `step_failed` | A step's own work failed. On a `run.failed` event, no edge handled the failure either |
| `executor_error` | The code that runs the step broke, as opposed to the step's own work failing |
| `timed_out` | A step ran longer than its limit |
| `outcome_unknown` | Nobody can tell whether a step's outside action happened, so the step is not repeated and no edge handles it |
| `output_too_large` | A step's output, or all outputs of the run together, exceeded the limit |
| `turn_limit` | An agent step used all its turns |
| `fork_source_gone` | The details of the run to continue from were deleted |
| `interrupted` | The run was open when the platform was restored from a backup |
| `history_lost` | The workflow server no longer knows the run |
| `terminated` | The run was ended in the workflow server, by an operator or by its time limit |
| `engine_error` | The run engine itself failed |
| `killed` | An operator ended the run at once, without waiting for its steps. Only `run.killed` can have this code |

### What an error may hold

The payload models have no field for free text, such as the text of an exception, a command's output or a server's answer. Such text can hold a credential in a form that no pattern knows, and events are not encrypted. It belongs in an encrypted object, named in the event's `payload_object_key`.

The database write path and the records import enforce these models on `run_events`, re-validating each payload from its plain JSON form so a payload built with `model_construct` is refused as well.

An event of a refusal or a failure says what went wrong in `error`, whose fields are optional except `code`:

| Field | Content |
|-------|---------|
| `code` | A `RunErrorCode` value. A reader turns it into text |
| `definitions` | `{kind, slug}` of the definitions that the error is about, the first 20 |
| `nodes` | The paths of the steps involved, such as the steps of a loop, the first 20; a path has at most 5 levels |
| `exit_code` | How a command ended, negative for a signal |
| `exception` | The name of an exception type. `RunError.from_exception(code, error)` takes only that from an exception, and leaves out a name that is not a plain identifier or that looks like a credential |

Build a payload with its constructor or `model_validate`. `model_construct` and `model_copy(update=...)` skip every check.

`scrub_message` is a second line of defence for text that is shown or logged. It replaces known credential formats with `[removed]`, drops everything after a name such as `password` or `authorization` that announces a value, and cuts the text to 500 characters. Pass the whole text to it: a token that was cut first may no longer be recognised. Its docstring lists what it removes and the main gaps. It cannot catch everything, so it is no reason to store outside text unencrypted.

### Other run types

`RunRequest` is the request to start a run: ids for the run, owner, project and workflow, the workflow version, an optional task and parent run, and the caller's `input`. `input` belongs to the caller, so it may hold any key, even one that names a credential. It is refused when it holds a NUL, a lone surrogate, a number that is not finite or an integer of more than 64 bits, or when it is nested deeper than 64 levels (`MAX_INPUT_DEPTH`). It is private to the run, so it must never go into an event or a database row, and it is left out of `repr`. Temporal stores the arguments of a workflow unencrypted unless a data converter encrypts them, and the worker's data converter does not. `ObjectRef(key, mac, size)` names a stored object and its fingerprint: `key` is 1 to 1024 safe path characters (`[A-Za-z0-9/_.-]+`) with no `..` and no empty or `.` segments, `mac` is `<key_id>:<64 lowercase hex digits>`, and `size` is a non-negative integer up to `MAX_COUNT`. Direct construction and `TypeAdapter(ObjectRef)` enforce these limits without repeating the rejected input in `ValidationError` text (wrapper types without `hide_input_in_errors`, and `errors()`/`json()`, can still include rejected values).

## Pauses

`contracts.pauses` holds what a waiting run asks and what a person may answer ([ADR 019](../../docs/adr/019-durable-pause-resume.md)). Nothing pauses a run yet. All names are also exported from `contracts`.

| `PauseKind` | Prompt | Answer |
|-------------|--------|--------|
| `question` | `QuestionPrompt`: `question`, `answer_type` (`text`, `boolean`, `integer`, `number` or `choice`), `choices` | `QuestionAnswer`: `value` |
| `permission_decision` | `PermissionDecisionPrompt`: `summary`, `permission_request_id`, `envelope_sha256` | `PermissionDecisionAnswer`: `verdict` (`approved`, `denied`), and the same id and hash |
| `artifact_approval` | `ArtifactApprovalPrompt`: `summary`, `artifact_id`, `artifact_ref` | `ArtifactApprovalAnswer`: `verdict` (`approved`, `changes_requested`, `rejected`), optional `annotations_ref` |
| `plan_approval` | `PlanApprovalPrompt`: `summary`, `plan_ref` | `PlanApprovalAnswer`: `verdict` (`approved`, `rejected`) |
| `outcome_unknown` | `OutcomeUnknownPrompt`: `summary` | `OutcomeUnknownAnswer`: `resolution` (`already_happened`, `safe_to_retry`, `abort_run`) |
| `operator_pause` | `OperatorPausePrompt`: optional `summary` | `OperatorResumeAnswer`: `action` (`resume`) |

`PauseStatus` is `open`, `answered`, `cancelled`, `expired` or `interrupted`.

- **Validation:** `PausePrompt` and `PauseAnswer` are unions told apart by `kind`. Validate them with `PAUSE_PROMPT_ADAPTER` and `PAUSE_ANSWER_ADAPTER`. A `TypeAdapter` of your own, or a plain model that holds a union, shows the rejected input in the text of its errors. `errors()` and `json()` always hold it, so do not log or send them. The error for an unknown field does not name it. `repr` shows no text of a prompt or an answer.
- **Stored objects:** `artifact_ref`, `plan_ref` and `annotations_ref` can name any stored object, because a prompt or an answer does not know its run. Whoever accepts or loads one must check that the object belongs to the run or the project.
- **Strictness:** the models are frozen, refuse unknown fields and convert nothing: `"true"` and `1` are no booleans, and a `Decimal` is no number. `choices` is a list or a tuple. An integer—and any whole-number float—lies between `-(2^53 - 1)` and `2^53 - 1`, and a number is finite.
- **Text** has 1 to 1,024 characters (`MAX_PAUSE_TEXT_LENGTH`) and is stored in Unicode form NFC. Line breaks, control, zero-width and bidirectional characters, and blanks at the start or end are refused. So are every space other than U+0020 and every character that shows nothing by itself or has no fixed meaning, such as the variation selector in some emoji or a private-use character, and so is a text that is itself a URL with a user name or password. A question has at most 32 choices (`MAX_PAUSE_CHOICES`), all different.
- **An answer against its prompt:** a `QuestionAnswer` alone does not know the declared type. `validate_pause_answer(prompt, answer)` checks the kind, the type or choice, and that a permission decision names the request and envelope that were shown.
- **Verdicts:** `pause_answer_verdict(answer)` returns a `PauseAnswerVerdict`, the only part of an answer that an event may hold. For a question it is `answered`. `PAUSE_KIND_VERDICTS` lists the verdicts of each kind.
- **Hash:** `hash_pause_answer(answer)` is the SHA-256 of the answer's RFC 8785 canonical JSON, without fields that are not set, with the domain separator `ad-pause-v1` (`PAUSE_ANSWER_HASH_DOMAIN`). A later release can compare a stored hash, so a new field of an answer must default to `None`. It does not cover the pause, so compare it together with the pause id. It has no key, so a short answer can be guessed from it: keep it out of events and logs.

`PauseId` is `pause-<cuid2>`. The prefix is not in `contracts.uids` yet, because registering one changes the database's checks.

## API contracts

`contracts.manifest.ROUTES` lists every route of the browser-facing API, and the OpenAPI 3.1 document and JSON Schemas are assembled from it. `LEGACY_UNMANIFESTED` lists the routes that the API serves but the manifest deliberately does not describe. `docs/adr/007-contracts-first-api.md` records the reasons.

### Manifest fields

A `Route` is a frozen dataclass with keyword-only fields:

| Field | Meaning |
|-------|---------|
| `method`, `path`, `operation_id` | The HTTP method, the path in OpenAPI `{param}` syntax and a unique operation id |
| `domain` | `health`, `identity`, `projects`, `catalog`, `admin_jobs` or `usage`; it becomes the operation's tag and the folder of its examples |
| `summary` | One line for API readers |
| `auth` | `public`, or `human` for a caller the platform has authenticated |
| `permissions` | The `Permission` values of which the caller needs any one. Empty exactly when `auth` is `public`. `test_manifest.py` refuses any other value |
| `constraints` | Conditions the handler enforces beyond the permissions, as sentences |
| `path_params`, `query`, `request` | Models whose fields become the path parameters, the query parameters and the request body. The fields of `path_params` are in the order of the path, and each is an id or a slug |
| `request_media_type` | `application/json` (default) or `multipart/form-data` |
| `responses` | A model, `Binary` (`application/octet-stream`) or `None` (no body, only for 204) for each status. A status needs a text in `contracts.openapi.RESPONSE_DESCRIPTIONS` |
| `status` | `implemented` when the API has the route, `planned` otherwise |
| `roadmap_entry` | The number of the entry that builds the backend, such as `1.2`, in the project's roadmap, which is not kept in this repository. `0.x` for a route that already exists |

A route documents every error its kind can return, and `test_manifest.py` checks this:

| Route | Statuses |
|-------|----------|
| Unsafe method (anything but `GET`) | 403 |
| `auth="human"` | 401, 403, 429 |
| Path parameters | 404 |
| A path, query or request model | 422 |
| A request body | 400 |
| `multipart/form-data` | 413, 415 |

A 400 is a body that cannot be decoded: text in an encoding that JSON does not allow, or a broken form. JSON with a syntax error is a 422, like a body with a wrong field.

Each operation is emitted with `x-auth`, `x-permissions`, `x-constraints`, `x-status` and `x-roadmap-entry`. There are no `securitySchemes`: the platform's ingress authenticates the caller, so `x-auth` and `x-permissions` are authoritative. Every operation with an unsafe method also requires the header `X-Platform-CSRF: 1`. Every non-2xx response is an `ErrorResponse`, whose `code` fixes the status (`contracts.ERROR_STATUS`).

The API enforces `X-Platform-CSRF: 1` with `Origin`/`Referer` checks on unsafe methods and returns `ErrorResponse` (`detail` and `code`) on non-2xx responses. No test yet compares FastAPI route models and status codes with the document.

### Writing models

- Every class name is unique across the package, ignoring case, because schema files share a directory. Do not use generic models: a name that is not a plain identifier (`[A-Za-z][A-Za-z0-9]*`) makes `build_openapi` raise `ContractError`.
- An API model does not reuse the name of a toolkit definition: no public class of `contracts.definitions`, and not the aliases `JsonPassthrough`, `EndpointUrlStr`, `ToolRef` and `ImageRepository`, which are not classes and so escape the uniqueness test. A model that wraps a definition takes a `Resource`, `Create`, `Update` or `List` suffix, as in `LogicalModelResource`.
- A model used as both a request and a response must have the same schema in both modes and must not refer to itself, directly or through another model. Pydantic otherwise names it `Model-Input` and `Model-Output`, which raises `ContractError`. A `Decimal` field also differs between the modes.
- A list response has the fields `items` and `next_cursor`, and takes `PageQuery` (`cursor`, `limit`) or a subclass. A list that is short by nature, such as the identities of one user, has only `items` and takes no `PageQuery`. The assembler marks every property named `next_cursor` with `x-cursor: true`, gives it a description, and raises `ContractError` when a route has a `cursor` query field without a `next_cursor` in its success response, or the other way round.
- Path, query and request models have no top-level field named `path`, `query`, `header` or `body`. FastAPI puts one of those names first in the location of a validation error, and the detail text drops it.
- A response model declares no defaults, so a generated client sees every field as present. Shared definitions embedded in a response are the exception.
- An id is typed with its alias from `contracts.uids`, such as `UserId`, in models and path parameters alike. Never write its pattern again, and never use a UUID. A malformed id, or an id of another kind, is a 422; a well-formed id that is unknown is a 404. So is an id that exists below another parent: an `identity_id` of another user is a 404.
- A slug is typed `contracts.definitions.Slug`, which refuses the form of a platform id. JSON Schema does not show that rule, so every route that takes a slug in its path, query or body lists `contracts.manifest.SLUG_CONSTRAINT` in `constraints`. `test_manifest.py` finds the slugs and checks this. Every route whose path starts with `/api/projects/{project_id}` lists `NON_MEMBER_CONSTRAINT` in the same way.
- A request normalises and restricts what it takes; a response takes what the database holds. A request types a login as `Login`, for example, and a response types it as `str`, because an import can store a login that the API would refuse. Ids and slugs keep their types in both, because the database checks the same rules.
- In a partial update (`PATCH`), a field that is left out keeps its value, and the handler reads `model_fields_set` to tell. Null is refused, except for a field whose stored value can be null, where it removes the value. `UserUpdate` and `ProjectUpdate` show how to write both.
- A boolean in a request body is typed `StrictBool`, so that text such as `"off"` or a number is refused and not guessed. A boolean in a query string is text by nature and stays `bool`.
- A query field is never null. Write `owner: UserId | None = None` to make it optional; the document lists it as an optional parameter of type string. Do not put `None` inside a `Literal` or a named type alias: the assembler removes only the null of the field's own union.
- A rule that JSON Schema cannot express, such as a limit across two fields, is written as a sentence. Put it in `Route.constraints`, or declare it on the model with `model_config = ConfigDict(json_schema_extra={"x-constraints": ["..."]})`. The operation's `x-constraints` lists the route's constraints followed by those of its path, query and request models, without repeats. A subclass that sets its own `json_schema_extra` replaces the `x-constraints` of its parent: repeat them, or use `Route.constraints`. A rule across query fields goes in the `description` of each field it concerns as well as in `x-constraints`, so a reader of one parameter sees it.
- A request type that trims its text publishes a pattern that allows whitespace at both ends. The published schema can still refuse text that the API accepts: `maxLength` counts the padding, and regular expression engines disagree on whether U+0085 and U+FEFF are whitespace. The API decides, so a client trims before it checks.
- Docstrings of models and enums are published as the descriptions in the schemas, so write them for the readers of the API.
- A validator message must never contain a submitted value. The message goes into the `detail` of a 422 response.
- `hide_input_in_errors` only affects the text of a `ValidationError`. Its `errors()` still hold the submitted value, so a handler never logs them without `include_input=False`.

### Identity and permissions

`contracts.identity` holds the models for users, their identities, the session, projects and memberships, and the permission matrix. The matrix is meant to be the one source for the API, to enforce it, and for the web interface, to hide controls by it. Nothing uses it yet: every route in this section and the next three is `planned`.

| Platform role | Permissions |
|---------------|-------------|
| `viewer` | `session.view`, `platform.catalog.view` |
| `operator` | those of `viewer`, and `platform.users.view`, `platform.catalog.manage`, `platform.usage.view` |
| `admin` | those of `operator`, and `platform.users.manage`, `platform.memberships.manage`, `platform.projects.list_all`, `platform.projects.create`, `platform.admin_jobs.view`, `platform.admin_jobs.manage`, `platform.legacy_config.manage`, `platform.permissions.revoke` |

| Project role | Permissions in that project |
|--------------|-----------------------------|
| `observer` | `project.view` |
| `member` | those of `observer`, and `project.operate`, `project.usage.view` |
| `admin` | those of `member`, and `project.members.manage`, `project.manage`, `approvals.decide` |

**A membership is always required.** A platform role grants nothing inside a project, not even to an `admin`. An `admin` can list every project and manage its members, which includes adding themselves.

**A new project has no members.** Its creator is not added, so nobody has a role in it until a caller with `platform.memberships.manage` adds the first member. Once a project has an admin, the last one cannot be removed or given another role.

**A project admin adds people by invitation.** Adding a member directly needs a `user_id`, and only `platform.users.view` can look one up. `POST /api/projects/{project_id}/invitations` takes a login instead and always answers an empty 204, so the inviter does not learn who has an account. The status, the body, the response time and the rate limit are the same for every login. An invitation is discarded unless it matches an active user who is not yet a member and is not the break-glass user. An open one closes for good when the person becomes a member, so accepting never changes an existing role. It also closes for good when the person or the inviter is deactivated, or when the inviter has no stored role left that allows inviting to the project. `POST /api/projects/{project_id}/invitations/withdraw` takes a login and withdraws the open invitation of that person, whoever sent it, also on an archived project. It answers the same empty 204 whether or not there was one. A membership that was already accepted stays, and the invited person is not told. Both routes take the login in the body, so that it reaches no URL and no access log. The inviter cannot list invitations, because a list that differed by login would show who has an account, and is not told when someone declines. An invited person finds the invitation in `GET /api/me/invitations` and accepts or declines it within 7 days (`INVITATION_TTL`). They appear in the member list only after they accept. The platform sends no email.

`effective_permissions` is the only place that turns roles into permissions. It also applies these limits:

- A Tailscale identity has a capability ceiling, and a role above it counts as the ceiling. A caller whose tailnet grants no capability gets `NO_CAPABILITY`, which allows a viewer and observer at most. Other identities have no ceiling.
- An unverified identity counts as a viewer and observer at most. Verification is an administrator's attestation that an account belongs to the user, not cryptographic proof of control.
- A break-glass session loses every permission in `BREAK_GLASS_STRIPPED` and cannot decide approvals.

It does not know whether the user is active: the caller refuses an inactive user first. The roles in a response (`platform_role`, `role`, `my_role`) are the stored ones, for display. A client decides with `permissions` and `project_permissions` of `GET /api/me`. The members of a project do not see each other's platform role: `ProjectMemberUser` leaves it out.

`Login` trims and lowercases a login and refuses whitespace, control and invisible characters and `/`. Different letters that look alike still pass. It accepts the form of a platform id. Only `POST /api/users` refuses that, with an error code of its own, 422 `login_reserved`; an invitation answers 204 as for every other login. The handler of `POST /api/users` makes that check on the normalised login: `USER-…` has the form of an id only once it is lowercased.

Whitespace at the ends of a display name or project name in a request is removed. The name needs at least one visible character. It holds no line break and no character that changes the text direction, which could disguise the text around it. Joiners and variation selectors are allowed, because some names and emoji need them.

### Admin jobs

`contracts.admin_jobs` holds an administrator's export and import jobs. A request starts a job and returns 202; the client then reads the job until its state is final. `ADMIN_JOB_TRANSITIONS` lists the states that can follow each state.

Every route needs `platform.admin_jobs.manage`, reading a job included. `platform.admin_jobs.view` guards no route, because a job result shows project names, memberships, the configuration of integrations, and outside accounts with the people they represent.

**An export is encrypted to its requester.** The request carries an age X25519 public key (`age-keygen -pq=false`), and only the holder of the private key can read the file. The private key stays on the client. A refused `recipient` never appears in an error message, because it can be a private key pasted by mistake. An export holds definitions only.

An export covers every project, or the one that `project_slug` names. A slug is unique only per owner, so when projects of several owners share it, `project_owner` names the login of the owner, as `<owner login>/<slug>` does for `director-db export`. Without it the request is a 409 whose `detail` names owners to choose from, each in double quotes as a JSON string, as many as fit; `contracts.admin_jobs.shared_slug_detail` writes it. `project_owner` accepts a login that `Login` refuses, such as `a b`, because an import can store one. A stored login with a control character or more than 320 characters cannot be named here; use `director-db export` for its projects.

**An import is reviewed before it is applied:**

1. Upload the signed bundle. `POST /api/admin/import-bundles` returns its `bundle_id` and `sha256`.
2. Start an import with both, with `merge`, and with `apply` false, the default. `merge` is required and has no default. With false, the importer refuses a bundle when a table that it writes to already holds rows, and `conflicts` of a dry run lists such tables, within its limit of 200. With true, it adds to those tables. A bundle with records, such as runs, is refused with either value: this API imports definitions only, and `director-db import` takes the others. This dry run writes nothing. It reports the row counts, the conflicts and the grants (below).
3. Send the request again with `apply` true. If the dry run listed grants, set `allow_role_grants` to true and `expected_role_grants_sha256` to the `role_grants_sha256` of the dry run. The import is refused when its grants are not exactly those. With `allow_role_grants` false, the importer refuses a bundle that holds any grant and writes nothing.

These rows of a bundle are grants:

- a user who is a platform `admin` or `operator`, or the break-glass user;
- a project membership with the role `admin`;
- an identity that is linked to a user who already exists, or that is verified and linked to a new user with a privileged role, or that is a break-glass identity;
- a credential, and every row that uses one: a model deployment, an integration bound to a project, or a model with such a deployment bound to a project;
- an integration bound to a project with an outside account: in the scope `credential` when it has a credential, and in the scope `account` when it has none yet. Either way `target.account` says who the tool acts as;
- a project that gets a data area and then has more than one, listed once with all its areas (scope `account`).

New viewers and memberships with the role `member` or `observer` are not grants. Neither are a tool bound without an account, whatever its `access`, a new outside account or data area, the first area of a project, and a binding of an agent, block or workflow, although that may reach a tool which the project already binds, or any model which the agent or block names. All of these need no `allow_role_grants` and show only in `counts`, so review those too.

`allow_role_grants` also needs `platform.users.manage`, and applying a grant of the scope `credential` or `account` needs `platform.catalog.manage` as well. `RoleGrant` has the fields and types that the importer hashes. Never shorten, reorder or redact `role_grants`: the reviewer would approve the hash of something they did not see. `conflicts` holds text to show, without a fixed format; do not parse it.

| Constant | Value | Meaning |
|----------|-------|---------|
| `MAX_BUNDLE_BYTES` | 64 MiB | The limit for an upload and for an encrypted export |
| `BUNDLE_TTL` | 1 hour | An upload is deleted after this time |
| `EXPORT_TTL` | 24 hours | An export is deleted this long after its request. Its job becomes `expired`, loses its `result` and keeps `finished_at` |
| `PENDING_TIMEOUT` | 15 minutes | A job that has not started by then fails with `timeout` |

### Model catalog

`contracts.catalog` holds the logical models that agents use, their state at the model gateway, the global credentials and which project may use which model. Every route is `planned`. A `viewer` can read the catalog; changing it, and binding a model to a project, needs `platform.catalog.manage`.

**A catalog model wraps a definition and never repeats it.** `LogicalModelResource`, `LogicalModelCreate` and `LogicalModelUpdate` hold a `LogicalModelDefinition` in `definition`, so the secret guard, the limits and the endpoint URL rules above apply to a request as they do to a file. A new field of the definition appears in the API by itself, and `test_definition_fields_pinned` then fails, so that the change is noticed. The definition keeps its defaults in a response too, so its optional fields are optional in a generated client, which treats a missing one as its default.

- **Credentials are named, never sent.** `deployment_credentials` holds the slug of a global credential, or null, for each deployment in the same order. A credential of an outside account, or one that was made for an integration, counts as missing, because a model is shared across projects. The 422 is the same as for a slug that does not exist, and `GET /api/credentials` lists only the slugs that a model can use: otherwise the platform would show whose accounts exist. There is no route to create a credential or to read its secret.
- **An update replaces everything.** `PUT /api/catalog/models/{slug}` takes the whole definition, every credential, and in `expected_version` the `version` that the change is based on. If someone else has changed the model since, the request is a 409.
- **A slug never changes.** `definition.slug` must equal the slug in the path. To rename a model, create a new one and delete the old one.
- **The deployments of a model are a fallback chain with one set of settings.** The gateway tries them in order and sends the same body to each, so they need the same `extra_body` and the same effective `cache_enabled`: that of the deployment or, when it is null, that of the model. The comparison is of the serialized text, so `1` and `1.0` count as different.
- **`extra_body` cannot set the fields in `RESERVED_EXTRA_BODY_KEYS`**, such as `model` and `stream`, in any mix of case, because the platform or the gateway controls them.

These last two rules apply to requests. An import writes to the database without them, so a response accepts a model that breaks them. One such model would otherwise make the whole list unreadable.

**A definition crosses the API without text that matches the credential patterns of the value scan.** An import looks for such text only in the values of `query_params` and in the slug of a model, so a description or an `extra_body` in the database can hold such text. A response shows `[redacted]` (`REDACTED`) in place of each value or mapping key that matches, and in place of the path of an `api_base`; further keys of one object show as `[redacted 2]` and so on. A request is refused when it holds text that a response would replace, and also when a whole value, key or URL path is such a placeholder, so that an update cannot store the placeholder: write the value again. A slug and the host of an `api_base` are names, so one made of words, such as `sk-platform-inference-gateway`, passes both ways although it matches a pattern. One that looks generated (20 letters and digits in a row, ten digits, or a Slack prefix) is treated as a key pasted by mistake: a request with it is refused, and a response shows `redacted-slug` (`REDACTED_SLUG`), or `redacted.invalid` for the host. The same holds for the slugs of credentials and of project bindings. Here the API differs from the scan of a file, which refuses every slug and host that matches but does not check mapping keys. A credential in another form, such as `Bearer ...`, is not recognised. An import refuses a model whose slug looks generated, and one named `redacted-slug`.

`ReconcileStatus` says whether the gateway serves the current version of a model. After a change it is `pending` until the gateway has taken the change over, or `failed` with the reason in `last_error`. That is a code (`ReconcileErrorCode`) and the place of the deployment, never text, because the answer of a gateway or a provider can repeat a key. `drifted` means that the gateway was changed from outside the platform, which the platform undoes.

The catalog and the credential list hold what belongs to the owner of the installation, so a slug names one model. What an import brings for another owner is not part of them, and a project of another owner cannot be bound to a model of the catalog. `is_global` says whether other models can override this one for a project. It is chosen when the model is created, is false unless the request says otherwise, and cannot be changed by an update. Being global does not bind a model to a project.

A project can use a model only once it is bound to it. Binding twice returns the first binding. A model cannot be deleted while a project is bound to it, so it can be unbound from an archived project too, although nothing new can be bound there.

### Usage, budgets and quotas

`contracts.usage` holds what model calls cost, the monthly budget of each logical model and what is left of the providers' quotas.

- **`Money` is decimal text**, such as `"3.0864175"`, with at most 12 decimals (`MONEY_DECIMALS`), always in US dollars. It is never a JSON number, and a client never passes it to `parseFloat` or `Number`, because both lose digits. Show it as it is, or calculate with a decimal library. `to_money` turns a cost of the gateway, a 64-bit float, into `Money` and rounds half-even.
- A cost query spans at most 400 days, or 2,000 hours when `granularity` is `hour`. Times are RFC 3339 text with an offset, never a number, and a `+` in a query string is written `%2B`. `group_by` repeats its key: `group_by=project&group_by=logical_model`. A query whose result would have more than 50,000 points over all series (`MAX_USAGE_POINTS`) is refused with 422.
- A group leaves out a dimension that its requests do not carry. A workload's request carries `run` but no confirmed project or user, so grouping by `project` does not show what workloads of that project cost (ADR 006, [Request path](../../docs/adr/006-bifrost-model-gateway.md#request-path)).
- The budget and quota routes need `platform.usage.view`, although their paths are below `/api/catalog`. Spending is more sensitive than the catalog: a `viewer` sees the models but not what they cost.
- These responses only grow. A change can add an optional field without a new major version, so a client ignores fields it does not know, although a response schema says `additionalProperties: false` for the current version. The description of the document says so too. Removing or renaming a field needs a new major `CONTRACT_VERSION`.

### Validation detail

`format_validation_detail(errors)` turns Pydantic's `ValidationError.errors()` into the `detail` of a 422 `ErrorResponse`: up to 5 errors as `<location>: <message>`, joined by `; ` and cut to 500 characters. A leading `path`, `query`, `header` or `body` is dropped from the location, so FastAPI's errors and those of a bare validator read the same. It reads only the type, location and message of an error, never the submitted value. It replaces the messages that echo input (an invalid UUID, an unknown union tag, a size unit, an import path) and the keys that the toolkit guards append to their messages. Unknown field names and other names that are not plain identifiers show as `<unknown field>` and `<field>`. A mapping key shows as `<key>` only when the key itself fails validation. Control characters become spaces.

A mapping key that looks like an identifier and does not fail validation can still appear in a location. `detail` therefore never holds a submitted field value, but it goes only to the caller who sent the request, and it is not trusted text for logs.

### Regeneration

```sh
make contracts-export
python -m contracts.export_api [--check]
```

This writes `libs/contracts/openapi/unified-api.openapi.json`, one self-contained `schemas/<Name>.schema.json` per component, the example index `examples.index.json` and the 422 example of each route with a path parameter. All have sorted keys and a trailing newline. Only components that a route reaches get a file. Schema files that no component produces are deleted. No other example is changed. `--check` writes nothing; it prints the differences and exits 1 when a file differs or is missing, or when a schema file is no longer produced. Run `make contracts-export` after every change to the manifest, a contract model or an example, and commit the result. It also writes the TypeScript files of the frontend, which [`apps/ui/README.md`](../../apps/ui/README.md#api-contracts) lists; the Python command alone does not. If the change affects an implemented route, also [record the contract of the frontend again](../../apps/ui/README.md#the-recorded-contract).

### Examples

Every documented response with a JSON body has one primary example. A 204 and a `Binary` response need none. The files are in `libs/contracts/openapi/examples`:

| File | Use |
|------|-----|
| `<domain>/<operationId>.<status>.json` | The primary example. Always needed for a 2xx status; for an error only when its text differs from the shared one. It keeps the code of the shared one: an example with another code is a variant |
| `_errors/<status>.json` | The shared primary example of an error status |
| `_errors/403.csrf_failed.json` | The shared 403 of a route with an unsafe method. A `GET` route uses `_errors/403.json` |
| `<domain>/<operationId>.422.json` | Generated for a route with a path parameter; do not edit it. It shows the error for an invalid first parameter, written by the real model. If the route also has a query or a body, the shared 422 is its variant `422.body`, unless the route has a file of its own for that variant. Delete the file when its route goes or loses its path parameter. The export does not notice a leftover file while the route still documents a 422 |
| `<domain>/<operationId>.<status>.<variant>.json` | A further example of the same status, such as `getMe.200.observer.json`. The variant is a lowercase name that may hold digits and underscores |

`contracts.openapi.resolve_examples` implements this lookup, and the export writes its result to `examples.index.json`: for each operation id, the file of each `<status>` and `<status>.<variant>`. Read the index instead of repeating the lookup. The export fails, and names the problem, when a response has no example or a file belongs to no route (whatever its suffix; hidden files are ignored), so a shared error file can be added only once a route documents its status.

`test_examples.py` validates every example against its response model. The primary example of a paged list has a `next_cursor` of null, and only a `.paged` variant has a cursor. Ids are a prefix, `aexample` and 16 digits, as in `user-aexample0000000000000001`, and timestamps are fixed.

## Unified permissions

`contracts.permissions` defines the shared models, RFC 8785 (JCS) canonical hashing, and `PolicyEngine` protocol used by the unified permissions system ([ADR 018](../../docs/adr/018-unified-permissions.md)). Nothing enforces these contracts yet.

- **Action classes:** `ActionClass` is partitioned into disjoint `STRICTLY_GATED_ACTION_CLASSES` (`code_publish`, `pr_auto_merge`, `outbound_voice`, `host_exec`, `capability_proposal`) and `GRANTABLE_ACTION_CLASSES` (`ci_rerun`, `pr_requeue`, `tracker_write`, `message_send`, `external_api_write`, `browser_submit`). `TAINT_OPT_IN_ACTION_CLASSES` (`ci_rerun`, `pr_requeue`) is the strict subset of non-prose, non-code classes eligible for `allow_when_tainted`. `is_strictly_gated`, `is_grantable_action_class`, and `may_opt_in_when_tainted` fail closed on unknown values.
- **Structured targets and limits:** `TargetRef` binds actions to NFC-normalized, visible provider identifiers (`provider`, `resource_kind`, `external_resource_id`, optional `path_segments` and `display_label`) and rejects path traversal (`..`, `.`), backslashes, percent escapes, wildcards (`*`, `?`, `%`, standalone `_`), control characters, and invisible/bidi characters. `GrantLimits` enforces positive integer bounds and paired fields (`per_subject_max` with `per_subject_kind`; `per_window_max` with `window_seconds`). `derive_subject_key` deterministically computes a server-side `subject_key` from canonical target identity and structured IDs, ignoring `display_label`.
- **Proposals, frozen envelopes, and RFC 8785 hashing:** `ActionProposal` carries the caller's request (naming `binding_id` and never `account_id`, with `CallerKind` `agent` or `workflow_step`, optional `agent_id` for agents, and optional non-authorizing `SuggestedGrantHint`, never a caller-supplied `tainted` flag or `subject_ids`). `FrozenActionEnvelope` binds `run_id`, `caller_kind`, broker-resolved `account_id` and `credential_id`, `tool_fingerprint`, and gateway-computed `disclosure_note`. Both models deeply freeze `arguments` (bounded in depth, node count, and byte size, with IEEE-754 safe integers `[-(2^53 - 1), 2^53 - 1]` — larger 64-bit IDs must be passed as strings — and verbatim strings/keys without Unicode normalization per RFC 8785 §3.2.2.2) and omit `arguments` from `repr`. `canonical_action_envelope` serializes the envelope using RFC 8785 (UTF-16 code-unit key ordering, context-independent ECMAScript number formatting, rejecting `NaN`/`Infinity`/non-JSON types/NUL/lone surrogates), and `hash_action_envelope` computes its SHA-256 hex digest with domain separator `ENVELOPE_HASH_DOMAIN` (`"ad-perm-v1"`). `parse_jcs_json` enforces a raw byte limit before decoding and rejects duplicate keys, non-finite numbers, and decoded NUL or lone surrogate characters.
- **ID prefixes and emergency revoke:** `contracts.uids` registers `permission_grant` (`grant`, `PermissionGrantId`), `permission_grant_use` (`guse`, `PermissionGrantUseId`), `permission_request` (`permreq`, `PermissionRequestId`), and `outside_action` (`outact`, `OutsideActionId`). `Permission.platform_permissions_revoke` is granted to `PlatformRole.admin` and retained under `break_glass` for emergency grant revocation.
- **PolicyEngine protocol:** `PolicyEngine` (`evaluate(request: PolicyEvaluationRequest, *, tainted) -> PolicyVerdict` and `validate_toml(toml_source) -> PolicyValidationResult`) isolates policy evaluation behind a runtime-checkable protocol covering both external actions (via `PolicyEvaluationRequest.from_proposal`) and worker-side local/read-only tool calls (with optional `agent_id`). `DefaultDenyPolicyEngine` fails closed (`PolicyDecision.deny`, reason `"policy_engine_not_configured"`) until a concrete engine is configured.
