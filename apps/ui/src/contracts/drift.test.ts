import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { EXAMPLES } from "../mocks/examples.gen.ts";
import { type OperationId, ROUTES } from "./routes.gen.ts";

const uiRoot = path.resolve(import.meta.dirname, "../..");
const EXAMPLES_FILE = "src/mocks/examples.gen.ts";
const GENERATED = [
	"src/contracts/api.d.ts",
	"src/contracts/index.ts",
	"src/contracts/routes.gen.ts",
	EXAMPLES_FILE,
];

const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), "contracts-"));

before(() => {
	execFileSync(
		process.execPath,
		["scripts/generate-contracts.mjs", "--out-root", outRoot],
		{ cwd: uiRoot },
	);
});

after(() => {
	fs.rmSync(outRoot, { recursive: true, force: true });
});

test("the generator writes only the files that are compared here", () => {
	const written = fs
		.readdirSync(outRoot, { recursive: true, withFileTypes: true })
		.filter((entry) => entry.isFile())
		.map((entry) =>
			path.relative(outRoot, path.join(entry.parentPath, entry.name)),
		);
	assert.deepEqual(written.sort(), [...GENERATED].sort());
});

for (const file of GENERATED) {
	test(`${file} matches the committed contracts`, () => {
		const fresh = fs.readFileSync(path.join(outRoot, file));
		const committed = fs.readFileSync(path.join(uiRoot, file));
		assert.ok(
			fresh.equals(committed),
			`${file} is out of date: run \`make contracts-export\` and commit the result`,
		);
	});
}

test("a field with a default is optional in the types", () => {
	const types = fs.readFileSync(
		path.join(outRoot, "src/contracts/api.d.ts"),
		"utf8",
	);
	assert.match(types, /\* @default false\n\s+\*\/\n\s+is_global\?: boolean;/);
});

test("the example index stays below 2 MiB", () => {
	const { size } = fs.statSync(path.join(outRoot, EXAMPLES_FILE));
	assert.ok(size < 2 * 1024 * 1024, `${size} bytes`);
});

// A mistake in the generator would be in the committed files too, so comparing
// them cannot show it. These tests compare the tables with their sources.
const openapiDir = path.resolve(uiRoot, "../../libs/contracts/openapi");
const readJson = (file: string) =>
	JSON.parse(fs.readFileSync(path.join(openapiDir, file), "utf8"));

type Operation = {
	operationId: OperationId;
	parameters?: {
		in: string;
		name: string;
		schema: { pattern?: string; format?: string };
	}[];
	[extension: `x-${string}`]: unknown;
};

test("ROUTES says what the OpenAPI document says", () => {
	const { paths } = readJson("unified-api.openapi.json") as {
		paths: Record<string, Record<string, Operation>>;
	};
	const seen: string[] = [];
	for (const [template, operations] of Object.entries(paths)) {
		for (const [method, operation] of Object.entries(operations)) {
			const params = (operation.parameters ?? [])
				.filter((parameter) => parameter.in === "path")
				.map(({ name, schema }) => {
					const { pattern, format } = schema;
					return [
						name,
						{ ...(pattern && { pattern }), ...(format && { format }) },
					];
				});
			seen.push(operation.operationId);
			assert.deepEqual(ROUTES[operation.operationId], {
				method: method.toUpperCase(),
				path: template,
				mswPath: template.replaceAll("{", ":").replaceAll("}", ""),
				params: Object.fromEntries(params),
				permissions: operation["x-permissions"],
				constraints: operation["x-constraints"],
				auth: operation["x-auth"],
				status: operation["x-status"],
				roadmapEntry: operation["x-roadmap-entry"],
			});
		}
	}
	assert.deepEqual(Object.keys(ROUTES), seen.sort());
});

test("index.ts has one alias for each model", () => {
	const { components } = readJson("unified-api.openapi.json");
	const source = fs.readFileSync(
		path.join(uiRoot, "src/contracts/index.ts"),
		"utf8",
	);
	const aliases = Array.from(
		source.matchAll(/^export type (\w+) = components\["schemas"\]\["\1"\];$/gm),
		([, name]) => name,
	);
	assert.deepEqual(aliases, Object.keys(components.schemas).sort());
});

test("EXAMPLES holds the files that the index of the examples names", () => {
	const index: Record<string, Record<string, string>> = readJson(
		"examples.index.json",
	);
	const bodies = Object.entries(index).map(([id, files]) => [
		id,
		Object.fromEntries(
			Object.entries(files).map(([key, file]) => [key, readJson(file)]),
		),
	]);
	assert.deepEqual(EXAMPLES, Object.fromEntries(bodies));
});
