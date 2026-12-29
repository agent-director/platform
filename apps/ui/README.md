# Agent Director web interface

`platform-ui` is a Next.js application in the root `pnpm` workspace.

```sh
mise exec -- pnpm --filter platform-ui run dev
mise exec -- pnpm --filter platform-ui run test
```

`test` runs every `src/**/*.test.ts` with Node's test runner.

## API contracts

The API is described in [`libs/contracts`](../../libs/contracts/README.md#api-contracts). `make contracts-export` writes that description to `libs/contracts/openapi` and then writes these files from it:

| File | Content |
|------|---------|
| `src/contracts/api.d.ts` | The types of every path, operation and model, from `openapi-typescript` |
| `src/contracts/index.ts` | One type alias for each model, such as `MeResponse` |
| `src/contracts/routes.gen.ts` | `ROUTES`: the method, paths, path parameter rules, permissions, constraints and status of each operation |
| `src/mocks/examples.gen.ts` | `EXAMPLES`: the example bodies of each operation, by `<status>` or `<status>.<variant>` |

Never edit these files by hand, and never merge them by hand after a rebase. Run `make contracts-export` and commit the result. `src/contracts/drift.test.ts` generates them again and fails when a committed file differs. Biome skips them.

`scripts/generate-contracts.mjs` writes them. It runs `openapi-typescript` from its own package, `tools/contracts-codegen`, because that generator needs TypeScript 5 and this application uses TypeScript 7. Nothing here depends on that package, so the frontend image does not install it.

### Using the types

- Import a model with `import type { MeResponse } from "../contracts/index.ts"`.
- A field with a default in the API is optional in the types. That holds for request fields such as `LogicalModelCreate.is_global`, and in a response only for the fields of `LogicalModelDefinition` and `ModelDeployment`. Treat a missing one as its default, which its comment names.
- An amount of money is a decimal string. Show it as text and never pass it to `parseFloat`.
- `permissions` in `ROUTES` lists alternatives: any one of them gives access. The list is empty for a route with the `auth` `public`, which needs none. `constraints` are further conditions, in words. The server enforces both. Use them only to decide what to show.
- The budget and quota routes need `platform.usage.view`, which a `viewer` does not have, because spending is more sensitive than the catalog. A viewer sees the catalog pages without budget panels.
- A route with the status `planned` has no backend yet.
- `EXAMPLES` is for mocks and tests. Do not import it from a page.

## API mocks

`src/mocks` answers every operation of the API with the examples of the contracts, including the operations that have no backend yet. It uses [Mock Service Worker](https://mswjs.io) (MSW): `server.ts` runs the mocks in Node for tests, and `browser.ts` runs them in a page. No page starts them yet. `public/mockServiceWorker.js` is the script that MSW needs in a browser; `.dockerignore` keeps it out of the image. MSW writes it, so do not edit it. After an update of `msw`, run this and commit the result, or a test fails:

```sh
mise exec -- pnpm --filter platform-ui exec msw init public --save
```

### Handlers

Each file in `src/mocks/handlers` holds the operations of one part of the API:

| File | Domain in the route manifest |
|------|------------------------------|
| `health.ts` | `health` |
| `me.ts`, `users.ts`, `surface-identities.ts` | `identity` |
| `projects.ts`, `members.ts`, `invitations.ts` | `projects`; `invitations.ts` also holds its routes below `/api/me` |
| `catalog.ts` | `catalog`, with the models that are bound to a project |
| `admin-jobs.ts` | `admin_jobs` |
| `usage.ts` | `usage` |
| `legacy.ts` | None: `/api/config` and `/v1/chat/completions`, which the prototype page uses |

To add an operation, add `http.<method>("<path>", contractRoute("<operationId>"))` to the file of its domain. A new file needs a test next to it and an entry in `handlers.ts`. Write the path as a double-quoted string, with `:name` for a parameter, because `tests/unit/test_module_boundaries.py` reads the source. That test fails when a route of the manifest has no handler or more than one. Two tables in `scenario.ts` may need an entry, and a test names the operation that lacks one:

- `SUCCESS_WITHOUT_EXAMPLE`, if the success has no JSON body;
- `EXAMPLE_IDS`, if the path has a new parameter, or if the example describes another id than the usual one.

If the example does not contain a parameter of the path, add the operation and the parameter to the list in `scenario.test.ts`.

The test next to each file except `legacy.ts` calls `testHandlers`, which tests every scenario, the CSRF check and each path parameter of the handlers in it. An operation with a request body or a required query needs a valid one there. The types check its fields, but not patterns or lengths. If a 404 is about something that the body names, such as the bundle of an import, add a second body as `missing` and give it an unknown id.

### Scenarios

A mock answers with the first success. To get another answer, select a scenario. That is a key of `EXAMPLES`, `<status>` or `<status>.<variant>`, or the status of a success without a JSON body, such as `204`:

```ts
setScenario("getMe", "200.observer"); // until resetScenarios()
```

The functions are in `scenario.ts`. In a test file, call `startMockServer()` from `testing.ts`: it starts and stops the mocks and resets the scenarios after each test. For a single request, for example from a development tool, send the header `x-mock-scenario: 200.observer` instead. An unknown scenario is an error.

The mocks keep no state. A `POST` does not change what a later `GET` returns, and an operation returns the same example for every id, filter and page.

Every mock checks two things itself, before it looks at the scenario:

- **CSRF:** a `POST`, `PUT`, `PATCH` or `DELETE` needs `X-Platform-CSRF: 1`, and its `Origin`, or else its `Referer`, must match the page. Otherwise the answer is the 403 `csrf_failed`. A browser adds both headers only after the service worker, so there the mock reads `request.referrer`, and a page with the referrer policy `no-referrer` gets the 403. In Node, `mockFetch` sends `Origin` and `X-Platform-CSRF`. The handlers in `legacy.ts` check `X-Requested-With` instead, as the API does today.
- **Path parameters:** a value that breaks its pattern gives the 422 of the operation. A slug in the form of an id passes, although the API refuses it, because the pattern does not show that rule.

It does not check a query or a JSON body. Select the scenario `422` to test how a page shows such an error. If the operation has the example `422.body`, that is the answer, because its example `422` is about the path. The mock of the bundle upload is the one exception: before it looks at the scenario, it also checks that the body is a multipart form (else 415) that can be read (else 400) and has a file in the part `bundle` (else 422).

Expect two more differences from the API: it will check who the caller is before it checks the path, and, unlike MSW, it may redirect or refuse a path with a slash at the end.

### The recorded contract

`pacts/platform-ui-unified-api.json` lists requests with the response that the web interface expects, in the Pact format. It is recorded from the mocks by their tests and is there to check the real API. It holds only operations with the status `implemented`, and of their answers only these:

- each 2xx status, with its primary example if it has a JSON body;
- the 404, with an unknown id as the last path parameter or in the body;
- the 422 of an invalid first path parameter.

Other errors and further examples are left out, and so are uploads and downloads. Ids, times and cursors match by shape. Every other recorded value must be equal, also an id that is a key of a map or part of a longer text. Fields and map keys that the API adds are ignored. [ADR 007](../../docs/adr/007-contracts-first-api.md#merging-recordings) has all rules.

After you set a route to `implemented`, or change a mock or an example of such a route, run `make contracts-export`, record the contract again and commit both:

```sh
mise exec -- pnpm exec nx run ui:pact-record
```

`ui:pact-check`, which `make nx-ci` runs, fails when the committed file is out of date.

### Building a page before its backend

- Every operation of the contracts has a mock, so a page needs no backend.
- Send `X-Platform-CSRF: 1` with every `POST`, `PUT`, `PATCH` and `DELETE`.
- Start the mocks in development only, once, and before the first request:

  ```ts
  let started: Promise<unknown> | undefined;

  export function startMocks() {
  	if (process.env.NODE_ENV === "development" && typeof window !== "undefined") {
  		started ??= import("../mocks/browser.ts").then(({ worker }) =>
  			worker.start(),
  		);
  	}
  	return started;
  }
  ```

  Await it in an effect of a client component. Each part is needed. Next.js also compiles such a component for the server, where `msw/browser` does not exist, so it needs the dynamic import and the check of `window`. React runs an effect twice in development, and a second `start()` is an error. The check of `NODE_ENV` keeps the mocks out of the production bundle.
