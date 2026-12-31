# ADR 007: Contracts-First API

## Status
Accepted

This record covers the rules for the contracts and the toolchain. The contract rules, the type generator, the mock handlers, the merge script, the FastAPI conformance check, and Pact provider verification are all in use.

Number 005 is reserved for the core data model record, so the gap in numbering is intentional.

## Context
The frontend and the Unified API are built separately, so both need one description of the API that is checked on each side. That description is an OpenAPI 3.1 document assembled from the Pydantic models in `libs/contracts`. Three tools have to work with it:

- a generator that turns the document into TypeScript types for `apps/ui`;
- a recorder that turns the frontend's Mock Service Worker (MSW) handlers into a contract file, so the mocks and the contract cannot differ. The file uses the Pact format: a list of example requests with the response expected for each;
- a verifier that replays the contract file against the FastAPI app. The file is committed, so no Pact broker is needed.

Two version pins made this uncertain. `apps/ui` uses MSW 3, while the compatibility table in the recorder's README lists only MSW 2 for version 4. Its package accepts MSW 2 or newer. `apps/ui` also uses TypeScript 7.0.2, whose main export no longer has the compiler API that type generators call.

## Decision: Contract Rules

### Source of the document
The OpenAPI 3.1 document is assembled from `libs/contracts`, not generated from the FastAPI app. `contracts.manifest.ROUTES` lists every route with its models, status codes, authentication, permissions and status. `contracts.openapi.build_openapi` turns the list into the document, and `python -m contracts.export_api` writes it, with one self-contained JSON Schema per component, the 422 example of each route with a path parameter and an index of the examples, to `libs/contracts/openapi`. The files are committed.

The document is assembled for three reasons:

- A route that is `planned` has no FastAPI handler yet, so a document generated from the app could not describe it. The frontend develops against the planned routes.
- FastAPI splits a model that is used for both a request and a response into `Model-Input` and `Model-Output` when its two schemas differ, and adds a 422 response to every route that validates input. The names and responses would follow from how a handler is written, not from the contract.
- `libs/contracts` keeps `pydantic` and `pyyaml` as its only runtime dependencies. The validator that checks the document is a development dependency of the repository.

### Conformance
A route conforms when the model classes it declares for the path parameters, query, request body and each response status are the classes the manifest names, and it returns the status codes the manifest lists. Conformance compares classes and status codes, never component names in a JSON document, because FastAPI's component names and automatic 422 responses differ from the assembled ones. A FastAPI route must take its query model as its only query source and its request model as its only body parameter, so that validation errors have the same locations as those the document describes. A multipart route whose handler reads the request stream itself has no request-model parameter, so its request model is not compared.

Today these checks run:

- `libs/contracts/tests/unit/test_manifest.py` checks the manifest's invariants: unique routes and operation ids, the error responses each kind of route must document, at least one known permission on a `human` route and none on a `public` route, the stated rules for slugs and project membership, and unique model names across the package.
- `libs/contracts/tests/unit/test_openapi_export.py` validates the assembled document against the OpenAPI 3.1 schema and compares the committed files with a fresh export.
- `libs/contracts/tests/unit/test_examples.py` validates every example payload against the model of its response.
- `apps/ui/src/contracts/drift.test.ts` generates the TypeScript files again and compares them with the committed ones.
- `tests/unit/test_module_boundaries.py` requires every mock handler in `apps/ui/src/mocks` to be a manifest route or a `LEGACY_UNMANIFESTED` route, every manifest route to have exactly one handler, and every `implemented` route and every `LEGACY_UNMANIFESTED` route to exist in the FastAPI app.
- `ui:pact-check` records the contract file from the mock handlers again and compares it with the committed one.
- `apps/core/tests/unit/test_conformance.py` checks every `implemented` route in the FastAPI app against `contracts.manifest.ROUTES` (2xx response model class identity, 2xx status code, request body / query / path parameters, and declared non-2xx responses from `contracts.fastapi_responses` overriding FastAPI's automatic `HTTPValidationError` with `ErrorResponse`), asserts that every route in the app is in `implemented ROUTES` ∪ `LEGACY_UNMANIFESTED`, asserts that `planned` routes are absent from the app, asserts that every non-public `LEGACY_UNMANIFESTED` route carries an authentication dependency, and verifies that implemented id/slug path parameters reject wrong-kind ids and id-shaped slugs with 422 `validation_failed`.
- `core:pact-verify` (`apps/core/tests/contract/test_pact_provider.py`, run with `PACT_DO_NOT_TRACK=true` and excluded from default pytest `testpaths`) replays `apps/ui/pacts/platform-ui-unified-api.json` against the real FastAPI app over loopback using `pact-python` `Verifier("unified-api", host="127.0.0.1")`, asserts that the verified interaction count equals the committed pact's interaction count, and verifies that no `/_pact` or `provider-state` routes exist in the app. `tests/unit/test_images.py` ensures `images/unified-api/Dockerfile` never copies `tests` into the image.

The API enforces `X-Platform-CSRF: 1` (with `Origin`/`Referer` verification) on unsafe methods and emits the `ErrorResponse` `{detail, code}` envelope on non-2xx responses.

`POST /v1/chat/completions` stays out of the manifest and is listed in `LEGACY_UNMANIFESTED`. It streams its response, which an OpenAPI response model cannot describe.

### Authentication and permissions
The document has no `securitySchemes`, no `security` entries and no `servers`. The platform's ingress authenticates the caller before a request reaches the API, so a client never sends a credential, and a security scheme would make a generated client demand one. A missing `security` entry therefore does not mean an operation is public. Each operation carries:

- `x-auth`: `public` or `human`;
- `x-permissions`: the permissions that grant access. Holding any one of them is enough, and a `human` operation lists at least one;
- `x-constraints`: conditions the handler enforces beyond the permissions, such as an extra permission for one body flag;
- `x-status`: `implemented` or `planned`;
- `x-roadmap-entry`: the roadmap entry that builds the backend, or `0.x` for a route that exists.

On a `planned` operation these describe intent. The server enforces every rule, and the document grants nothing.

A caller who is not a member of a project receives 404 from that project's routes, not 403, unless the caller holds one of the route's platform-level permissions. A caller who cannot see a project cannot tell that it exists, unless they are invited to it: an open invitation shows its name and slug. A member who lacks a permission receives 403.

### Errors and status codes
Every non-2xx response has the body `ErrorResponse {detail, code}`. The code fixes the status:

| Code | Status | Meaning |
|---|---|---|
| `bad_request` | 400 | The request is malformed at the transport level, or its body cannot be decoded. |
| `unauthenticated` | 401 | The request has no authenticated identity. |
| `identity_not_registered` | 403 | The identity is authenticated but has no user record. Unknown logins are rejected until an administrator creates the user. |
| `forbidden` | 403 | The caller lacks a required permission. |
| `csrf_failed` | 403 | An unsafe request failed the CSRF check. |
| `not_found` | 404 | The resource does not exist or is not visible to the caller. |
| `conflict` | 409 | The request conflicts with the current state of the resource. |
| `gone` | 410 | The resource is no longer available. |
| `payload_too_large` | 413 | The request body is too large. |
| `unsupported_media_type` | 415 | The media type of the request body is not supported. |
| `validation_failed` | 422 | The request failed validation. |
| `login_reserved` | 422 | The login of a new user has the form of a platform id. |
| `rate_limited` | 429 | The caller sent too many requests. |
| `not_implemented` | 501 | The operation is not implemented. |
| `unavailable` | 503 | The service is temporarily unavailable. |

`contracts.ERROR_STATUS` holds the table, and `contracts.STATUS_FALLBACK_CODE` gives the code for an error that has only a status (403 gives `forbidden`, 422 gives `validation_failed`). `contracts.format_validation_detail` writes the `detail` of a 422 from Pydantic's errors, so a served error and a documented example read the same. There are two differences: a request with no body, which FastAPI reports as `Field required`, and a body that is not valid JSON, which FastAPI reports as `JSON decode error` and Pydantic words differently. A body that cannot be decoded at all, such as text in an encoding that JSON does not allow or a broken form, is a 400 and has no such errors. The function never includes a submitted value. A mapping key from the request that looks like an identifier can appear in the location, so `detail` goes only to the caller who sent the request and is not trusted text for logs.

Every unsafe method requires the header `X-Platform-CSRF: 1`, which the document lists as a required parameter.

### Rules for models
"Writing models" in [`libs/contracts/README.md`](../../libs/contracts/README.md#writing-models) holds the rules for contract models, including the two cases in which `build_openapi` raises `ContractError`. The manifest's policy rules are checked by `test_manifest.py`, not by the assembler.

The catalog models embed `LogicalModelDefinition` in requests and in responses, and its fields have defaults. Pydantic gives a field with a default the same schema in validation and serialization mode unless `json_schema_serialization_defaults_required` is set. The catalog sets neither that option nor `json_schema_mode_override`, so one component serves both directions, and `test_catalog_routes_build` fails if that changes. The cost is that these fields are optional in a response.

### Cursor marker
The assembler marks every component property named `next_cursor` with `x-cursor: true`. Every paged list uses that name, and a marker written by hand in each model could be forgotten without any error. The script that merges recorded contracts (see "Merging recordings") uses the marker to give cursors a type match.

### Examples
Example payloads live in `libs/contracts/openapi/examples/<domain>/<operationId>.<status>.json`. A second example for the same status adds a suffix, as in `<operationId>.<status>.<variant>.json`. The primary example of a paged list has a `next_cursor` of null.

Most errors look the same on every route, so a route needs its own file only for a success and for an error that says something specific. Every other error uses the shared `examples/_errors/<status>.json`. The 403 has two shared files: a failed CSRF check for a route with an unsafe method, and a missing permission for a `GET` route.

A route with a path parameter has its own 422, which the export generates by giving the path model an invalid first parameter. `contracts.format_validation_detail` writes the text, which names the pattern of that parameter. When such a route also has a query or a body, the index has a second example, `422.body`, because the first one does not fit an error in a form. It is the shared 422, unless the route has a file of its own for it.

The export changes no other file in `examples/`. It writes `libs/contracts/openapi/examples.index.json`, which lists the resolved file of every operation and status. The lookup rule therefore exists once, in Python, and a consumer in another language reads the index. The export fails when a documented response has no example or when a file belongs to no route.

## Decision: Toolchain

### Versions

| Purpose | Package | Version |
|---|---|---|
| Record contracts from MSW handlers | `@pactflow/pact-msw-adapter` | 4.0.3 |
| Verify contracts against FastAPI | `pact-python` (with `pact-python-ffi` 0.5.14.0) | 4.3.0 |
| Generate TypeScript types | `openapi-typescript` | 7.13.0 |
| Compiler used only by the generator | `typescript` | 5.9.3 |

`apps/ui` stays on MSW 3 and TypeScript 7.

### Type generator
`openapi-typescript` runs in its own workspace package, `tools/contracts-codegen`, with its own TypeScript 5.9.3. The generated file is committed and type-checks under TypeScript 7. The `typecheck` script of `platform-ui` checks it in a second run, because `skipLibCheck` leaves out every `.d.ts` file.

`make contracts-export` exports the OpenAPI document and then runs `apps/ui/scripts/generate-contracts.mjs`, which writes four files to `apps/ui/src`:

- `contracts/api.d.ts` is the generator's output, with the versions of the generator and its compiler in the header. `defaultNonNullable` is false, so a field with a default is optional.
- `contracts/index.ts` has one alias for each model.
- `contracts/routes.gen.ts` holds what the generator drops: the `x-` fields of each operation and the patterns of the path parameters.
- `mocks/examples.gen.ts` holds the example bodies that `examples.index.json` lists. They are embedded because the frontend image is built from `apps/ui` alone.

`platform-ui` does not depend on `tools/contracts-codegen`, so the frontend image build does not install it. TypeScript is also an optional peer dependency of Nx, which that build does install, and pnpm would give Nx the TypeScript 5 of the generator. The override `nx>typescript: "-"` in `pnpm-workspace.yaml` prevents this. Renovate keeps the compiler of the generator below version 6.

The other two candidates fail with TypeScript 7:

- `openapi-typescript` 7.13.0 next to TypeScript 7.0.2 has an unmet peer dependency (`^5.x`). With strict peer checks off, it crashes when imported.
- `@hey-api/openapi-ts` 0.99.0 installs next to TypeScript 7.0.2, then crashes when imported.

Both crash because `ts.factory` or `ts.SyntaxKind` is missing. A prerelease of `@hey-api/openapi-ts` works with TypeScript 7 and would avoid the second compiler, but we do not pin a snapshot build. `openapi-typescript` is in maintenance mode, so its support for TypeScript 7 may never come. We will look again when either project releases a version that has it.

### Merging recordings
`node --test` runs each test file in its own process, so each file writes its own fragment. `apps/ui/scripts/merge-pacts.mjs` turns the fragments into one contract file, `apps/ui/pacts/platform-ui-unified-api.json`. Merging is required: the raw adapter output has request ids as descriptions, empty provider states, and volatile headers, and it does not verify.

Two markers drive the merge:

- `x-mock-scenario-key` is a response header that the mock of every contract route sets. Its value is `<operationId>:<status>`, such as `getMe:200`. An extra example for the same status adds a suffix: `getMe:200.observer`. The 422 of a path has no suffix if only the first parameter is invalid, because only that one has the text of the example, and `.path` otherwise. The 422 of a query or a body has `.body`, or the suffix of its own example: `createUser:422.login_reserved`. The request of a 404 names something that no example has: the last path parameter, or an id in the body, is a well-formed unknown value. With the id of the example, one request would be recorded with both a 200 and a 404.
- `x-status` is a field that every operation in the OpenAPI document must carry. It is `implemented` when the API has the route, and `planned` otherwise.

The merge script:

1. Reads fragments in code-unit filename order. It never uses `localeCompare`.
2. Matches each request path to an OpenAPI path template, trying templates with fewer parameters first. A path that matches nothing is dropped with a warning.
3. Fails if the operation named in `x-mock-scenario-key` differs from the matched `operationId`.
4. Keeps an interaction only if its operation is `x-status: implemented`, its scenario key has no suffix, and its status code is a 2xx, 404 or 422. Identity, CSRF and rate limits are left to the tests of the API. It leaves out routes with a multipart request or a binary response. It fails if the status in the key of a kept interaction differs from the status of the response.
5. Rebuilds each interaction from an allowlist. Request headers: `content-type` and `x-platform-csrf`. Response headers: `content-type`. An empty request body is dropped. `X-Platform-CSRF` is the CSRF header the API requires on unsafe methods.
6. Writes the description (`GET /api/me -> 200`), the provider state (`getMe:200`), and Pact specification version 3.0.0, replacing what the adapter wrote.
7. Converts query strings to the version 3 map form.
8. Walks the response schema next to the body and adds matching rules: the field's own pattern for an id, a pattern for `date-time` values, and a type match for pagination cursors. An id is a field whose pattern ends with `-[a-z][a-z0-9]{23}$`; a test in `libs/contracts` keeps that true. Where a text, a list or an object could belong to two branches of an `anyOf` or `oneOf`, it fails, because it cannot choose the rule. Every other recorded value must be equal, and a list must have the recorded length. That includes a slug, a null, the recorded entries of a map, and an id inside a longer text such as `download_path`. Pact ignores additional fields, and additional keys of a map too.
9. Removes identical interactions, and fails if two different ones share a description or if one request has two answers.
10. Fails when an operation from step 4 lacks an interaction for one of its 2xx, 404 or 422 statuses. A 422 is needed only with a path parameter. It also fails when no interaction is left.
11. Sorts interactions and object keys, and writes two-space JSON with a trailing newline.

### Identity headers in provider states
A provider state names the situation the API must be in before a request is replayed, such as `getMe:200`. A handler in the tests sets it up.

Some interactions need a signed-in caller and some need none. `pact-python` cannot set a header for one interaction: `add_custom_header` applies to every request.

The verifier therefore runs the FastAPI app inside a small ASGI wrapper that exists only in the tests. The handler for each provider state tells the wrapper which identity headers to add. This needs one verifier run and keeps identity headers out of the committed contract. Headers that are the same for every request, such as `Origin` and `X-Platform-CSRF`, can use `add_custom_header`.

## Spike Results
The tests ran on 2026-12-21 on macOS arm64 with Node 26.14.0, pnpm 12.27.0, and Python 3.14, the version CI uses. All rows are runtime results. The FastAPI test app returned a different UUID, timestamp, and cursor from the recorded ones.

### Recording and verification

| Requirement | Evidence | Basis | Result |
|---|---|---|---|
| The adapter installs under the repository's pnpm supply-chain settings | 51 packages, no build-script error, no new `allowBuilds` entry | runtime | Pass |
| The release-age rule was active in that install | A version of `msw` published the same day was refused | runtime | Control |
| The adapter records under MSW 3 with `node --test` | 5 tests in 3 files gave 3 fragments with 1, 2, and 6 interactions | runtime | Pass |
| Request headers, response headers, and bodies are recorded | All present, including `x-mock-scenario-key` | runtime | Pass |
| Requests outside the URL filter are not recorded | `GET /v1/models` was left out | runtime | Pass |
| A handler may read the request body directly | Writing fails and the whole file's fragment is lost. Reading from `request.clone()` works | runtime | Fail |
| The merge gives the same bytes every time | 200 and 401 for one operation: 2 interactions, same hash in 3 recordings. 2xx, 404, and 422 for all operations: 5 interactions, same hash in 3 recordings. All 9 raw fragments had different hashes | runtime | Pass |
| Different values of the same shape verify | Exit 0 for both merged files | runtime | Pass |
| The matching rules are what make that pass | The same file without rules: exit 1 | runtime | Control |
| A renamed response field fails | Exit 1, `Actual map is missing the following keys: login` | runtime | Pass |
| A wrong UUID, date-time, or type fails | Exit 1 each | runtime | Pass |
| Other values must match exactly | Exit 1, `Expected 'admin' (String) to be equal to 'viewer' (String)` | runtime | Pass |
| An extra response field fails | Exit 0: Pact ignores it | runtime | Fail |
| An unmerged fragment verifies | Exit 1 on `x-mock-scenario-key` | runtime | Fail (expected) |
| Provider-state handlers run inside the test process | Setup and teardown were called for each state, on a thread that `pact-python` starts | runtime | Pass |
| `pact-python` fits the locked Python dependencies | Resolves for Python 3.11, the repository's minimum; only `pact-python` and `pact-python-ffi` are new | runtime | Pass |
| Example JSON embedded in a `.ts` module type-checks under TypeScript 7 | Exit 0 with the repository `tsconfig.json`; a wrong assignment gives TS2322 | runtime | Pass |

### Identity per interaction
Tested against an app that returns 401 without an identity header, with one 200 and one 401 interaction:

| Requirement | Evidence | Basis | Result |
|---|---|---|---|
| No identity header | Exit 1, `expected 200 but was 401` | runtime | Control |
| One static custom header | Exit 1; the 401 interaction gets 200 | runtime | Fail |
| `add_custom_header` called from a state handler | Exit 1; the header arrives one interaction late | runtime | Fail |
| ASGI wrapper set by the state handler | Exit 0 | runtime | Pass |
| One verifier per state, with a filter and a static header | Exit 0. A mistyped filter would match nothing and still pass | runtime | Pass |
| Value generated from the provider state | Exit 0, but the contract must then contain the identity header | runtime | Pass |

### Type generation
Installs used the repository's supply-chain settings plus strict peer checks, which the repository does not set.

| Requirement | Evidence | Basis | Result |
|---|---|---|---|
| `openapi-typescript` 7.13.0 with TypeScript 7.0.2 | `ERR_PNPM_PEER_DEP_ISSUES`; with strict peers off, crashes on import | runtime | Fail |
| `@hey-api/openapi-ts` 0.99.0 with TypeScript 7.0.2 | Installs; crashes on import | runtime | Fail |
| `openapi-typescript` 7.13.0 with its own TypeScript 5.9.3 | Installs, generates, and type-checks under TypeScript 7, also with `skipLibCheck` off | runtime | Pass |
| `@hey-api/openapi-ts` 0.99.0 with its own TypeScript 5.9.3 | Installs, generates, and type-checks | runtime | Pass |
| `@hey-api/openapi-ts` `0.0.0-next-20260930190945` with TypeScript 7.0.2 | Installs, generates, and type-checks; prerelease only | runtime | Pass |
| The generated types reject wrong values | Wrong enum member, wrong constant, and missing field each fail to compile | runtime | Pass |
| The generated file is the same every time | Same hash in 3 runs | runtime | Pass |
| Two TypeScript versions in one pnpm workspace | `pnpm install` and `--frozen-lockfile` both succeed | runtime | Pass |
| A frontend-only install leaves out TypeScript 5 | `pnpm install --filter platform-ui...` installed only 7.0.2 | runtime | Pass |
| Run the generator as the package's own binary through `pnpm exec` | `ERR_PNPM_RECURSIVE_EXEC_FIRST_FAIL` | runtime | Fail |
| Run the generator as a package script | `pnpm --filter @agent-director/contracts-codegen run generate <in> <out>` works | runtime | Pass |

### Not tested
Linux and CI runs, streamed (server-sent event) responses, the browser worker, Nx targets, the frontend image build, the adapter with the real `apps/ui` handlers, and `pact-python` inside pytest. In the merge script, three branches were written but never triggered: the unmatched path, the operation mismatch, and the shared description.

### Excerpts
One raw recorded interaction (body omitted):

```json
{"description": "86ff7c094ecd08", "providerState": "", "request": {"method": "GET", "path": "/api/me", "headers": {"accept": "*/*", "accept-encoding": "gzip, deflate", "accept-language": "*", "connection": "keep-alive", "host": "localhost", "sec-fetch-mode": "cors", "user-agent": "node"}}, "response": {"status": 401, "headers": {"content-length": "55", "content-type": "application/json", "x-mock-scenario-key": "getMe:401"}}}
```

A merged interaction (body and rules trimmed to one volatile field):

```json
{
  "description": "GET /api/me -> 200",
  "providerStates": [{"name": "getMe:200"}],
  "request": {"headers": {}, "method": "GET", "path": "/api/me"},
  "response": {
    "body": {
      "login": "ada@example.com",
      "platform_role": "viewer",
      "user_id": "0b8f8a52-6c1e-4d0f-9a55-0d5f1f6f2a11"
    },
    "headers": {"content-type": "application/json"},
    "matchingRules": {
      "body": {
        "$.user_id": {"combine": "AND", "matchers": [{"match": "regex", "regex": "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"}]}
      }
    },
    "status": 200
  }
}
```

The two generators that fail under TypeScript 7:

```text
openapi-typescript:   const BOOLEAN = ts.factory.createKeywordTypeNode(ts.SyntaxKind.BooleanKeyword);
                      TypeError: Cannot read properties of undefined (reading 'createKeywordTypeNode')
@hey-api/openapi-ts:  any: ts.SyntaxKind.AnyKeyword,
                      TypeError: Cannot read properties of undefined (reading 'AnyKeyword')
```

## Consequences

### Positive
- The mocks the frontend develops against are the source of the contract the API is checked against.
- The contract and the generated types came out byte-identical in repeated runs on macOS arm64, so a drift check can compare files.
- No Pact broker and no provider-state endpoint are added to the deployed system.
- The frontend can develop against routes that the API does not have yet, and the manifest states which routes those are.
- A change to the manifest or to a contract model shows up as a diff of the committed OpenAPI document and JSON Schemas.

### Negative
- The repository carries a second TypeScript version until a generator supports version 7.
- We own the merge script, because the adapter's output cannot be verified as it is.
- Pact ignores extra response fields and accepts a contract with nothing in it. It cannot be the only check; `apps/core/tests/unit/test_conformance.py` and the interaction-count assertion in `test_pact_provider.py` cover both gaps.
- Every route is written in the manifest and in a mock handler, and once it is implemented also in the API with its provider state. After each change the committed files must be regenerated with `make contracts-export`, and for an implemented route also with `ui:pact-record` and verified with `core:pact-verify`.

### Mitigations
**For the MSW handlers:**

- Read request bodies from a clone: `await request.clone().json()` or `.clone().formData()`. The adapter clones the request after the handler has run, so a direct read makes it fail and lose every interaction in that test file. This applies to multipart handlers too. It also happens on MSW 2.15.0, so an older MSW does not help.
- Read the whole body before answering, also when the answer does not depend on it. Node aborts an upload that is still being sent when the answer is ready, and the recording fails in the same way. `contractRoute` does this for every contract route.
- Do not expect `Origin` or `Referer` in a browser. The browser adds them after the service worker, so the CSRF check of the mocks falls back to `request.referrer` (tested with MSW 3.0.10 in Chrome).
- Record one request per scenario key. Give a 422 caused by the request body a suffix, such as `<operationId>:422.body`, so the merge script can leave it out.
- Give each test file its own `pactOutDir`, and empty the parent folder before recording. The adapter names its file after the consumer and provider only, so test files that share a folder overwrite each other (read in its source).
- Call `verifyTest()` before `writeToFile()`. It does not report every request that is missing (read in its source), so the merge script fails when a required interaction is missing. The adapter's `timeout` can stay at its default: it starts when the handler has already run.
- Pass the adapter a silent `logger`; it logs every match by default.

**For the contract verification tests:**

- Assert that `len(verifier.results["interactionResults"])` equals the number of interactions in the file. An empty file, an empty directory, and a filter that matches nothing all pass, even with `set_error_on_empty_pact(enabled=True)`.
- Create the verifier with `Verifier("unified-api", host="127.0.0.1")`. The default host is `localhost`, and a `127.0.0.1` transport then raises `ValueError`.
- Set `PACT_DO_NOT_TRACK=true` in the Nx target and in CI. Usage reporting is on by default.
- Seed the ids of the examples in the provider states, because some of them must match exactly. Start each interaction from a freshly reset database: some requests create what another state seeds.
- Test the keys of an id-keyed map, such as `project_permissions` of `getMe`, for equality in the tests of the API. Pact accepts an additional key, and a schema allows any id.
- Give every provider state a handler. A state without one raises `KeyError`, and the verifier exits 1.
- Make state handlers thread-safe. They run on a different thread from the test.
- Reproduce nulls exactly. A timestamp recorded as `null` fails if the API returns a value.
- Check for extra response fields in a separate conformance test between FastAPI and `libs/contracts`.
- When MSW, the adapter, or `pact-python` changes version, repeat the recording and verification checks. When either TypeScript or the generator changes, repeat the type generation checks.

**For the OpenAPI document and type generation:**

- Mark pagination cursors in the document, so the merge script can give them a type match. The marker is `x-cursor: true`, which the assembler sets on every property named `next_cursor`.
- Set `defaultNonNullable: false`. Otherwise a request field with a default becomes mandatory in TypeScript.
- Do not declare defaults on response models. With that setting, a response field with a default becomes optional in TypeScript. Shared definitions embedded in a response are the exception: there, the UI treats a missing field as its default.
- Avoid volatile values inside free-form maps. The merge script does not walk `additionalProperties`, so those values must match exactly.
- Run the generator through the `generate` package script with absolute paths, because the script runs in the package directory.
- Add the generator and compiler versions to the generated file's header. The default header has no version.
- Expect binary fields to be typed as `string`, and `JsonValue` as `unknown`.
