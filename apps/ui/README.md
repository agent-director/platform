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
