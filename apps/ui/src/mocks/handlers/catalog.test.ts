import type { LogicalModelResource } from "../../contracts/index.ts";
import { EXAMPLE_IDS, exampleFor } from "../scenario.ts";
import { testHandlers } from "../testing.ts";
import { catalogHandlers } from "./catalog.ts";

const created = exampleFor("createModel", "201") as LogicalModelResource;
const updated = exampleFor("updateModel", "200") as LogicalModelResource;

testHandlers(import.meta.filename, catalogHandlers, {
	createModel: {
		json: {
			definition: created.definition,
			deployment_credentials: created.deployment_credentials,
			is_global: created.is_global,
		},
	},
	updateModel: {
		json: {
			definition: updated.definition,
			deployment_credentials: updated.deployment_credentials,
			expected_version: updated.version - 1,
		},
		// The slug in the body must equal the one in the path, also for a 404.
		missing: {
			definition: {
				...updated.definition,
				slug: EXAMPLE_IDS.unknown.slug ?? "",
			},
			deployment_credentials: updated.deployment_credentials,
			expected_version: updated.version - 1,
		},
	},
});
