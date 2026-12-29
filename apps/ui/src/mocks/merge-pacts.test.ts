import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";

// The frontend image is built without `scripts`, and its build checks the types of
// this file, so the path must not be a literal that TypeScript resolves.
const script = path.resolve(
	import.meta.dirname,
	"../../scripts/merge-pacts.mjs",
);
const { merge, mergeInteractions, recordContract, run } = await import(script);

const ID = "project-aexample0000000000000001";
const ID_PATTERN = "^project-[a-z][a-z0-9]{23}$";
const SLUG_PATTERN = "^[a-z0-9][a-z0-9-]{0,62}$";
const DATE_TIME =
	"^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d+)?(Z|[+-]\\d{2}:\\d{2})$";

const json = (schema: object) => ({
	content: { "application/json": { schema } },
});
const error = json({
	type: "object",
	properties: { detail: { type: "string" } },
});
const nullable = (schema: object) => ({ anyOf: [schema, { type: "null" }] });

const PROJECT = {
	type: "object",
	required: ["kind", "id"],
	properties: {
		kind: { const: "project", type: "string" },
		id: { type: "string", pattern: ID_PATTERN },
		slug: { type: "string", pattern: SLUG_PATTERN },
		owner_id: nullable({ type: "string", pattern: ID_PATTERN }),
		created_at: { type: "string", format: "date-time" },
		archived_at: nullable({ type: "string", format: "date-time" }),
		grants: { type: "object", additionalProperties: { type: "string" } },
		links: {
			anyOf: [
				{ type: "string" },
				{ type: "array", items: { type: "string", pattern: ID_PATTERN } },
			],
		},
		parent: nullable({
			oneOf: [
				{ $ref: "#/components/schemas/Tombstone" },
				{ $ref: "#/components/schemas/Project" },
			],
		}),
	},
};
const TOMBSTONE = {
	type: "object",
	required: ["kind", "id"],
	properties: {
		kind: { const: "tombstone", type: "string" },
		id: { type: "string" },
	},
};
const document = {
	paths: {
		"/api/projects": {
			get: {
				operationId: "listProjects",
				"x-status": "implemented",
				responses: {
					200: json({ $ref: "#/components/schemas/ProjectList" }),
					401: error,
					// Without a path parameter, no recording of a 422 is needed.
					422: error,
				},
			},
		},
		"/api/projects/{project_id}": {
			patch: {
				operationId: "updateProject",
				"x-status": "implemented",
				responses: {
					200: json({ $ref: "#/components/schemas/Project" }),
					404: error,
					422: error,
				},
			},
			get: {
				operationId: "getProject",
				"x-status": "implemented",
				responses: { 200: {} },
			},
			delete: {
				operationId: "deleteProject",
				"x-status": "planned",
				responses: { 204: {} },
			},
		},
		"/api/projects/{project_id}/file": {
			get: {
				operationId: "download",
				"x-status": "implemented",
				responses: { 200: { content: { "application/octet-stream": {} } } },
			},
		},
		"/api/projects/import": {
			get: {
				operationId: "getImport",
				"x-status": "planned",
				responses: { 200: {} },
			},
			post: {
				operationId: "upload",
				"x-status": "implemented",
				requestBody: { content: { "multipart/form-data": {} } },
				responses: { 201: json({ type: "object" }) },
			},
		},
	},
	components: {
		schemas: {
			Project: PROJECT,
			ProjectList: {
				type: "object",
				properties: {
					items: {
						type: "array",
						items: {
							oneOf: [
								{ $ref: "#/components/schemas/Tombstone" },
								{ $ref: "#/components/schemas/Project" },
							],
						},
					},
					next_cursor: { ...nullable({ type: "string" }), "x-cursor": true },
				},
			},
			Tombstone: TOMBSTONE,
		},
	},
};

type Interaction = ReturnType<typeof interaction>;

/** An interaction as the adapter writes it. */
function interaction(
	request: string,
	key: string,
	body: unknown,
	more: { query?: string; requestBody?: unknown } = {},
) {
	const [method, url] = request.split(" ");
	return {
		description: Math.random().toString(16),
		providerState: "",
		request: {
			method,
			path: url,
			headers: {
				accept: "*/*",
				"content-type": "application/json",
				host: "localhost",
				origin: "http://localhost",
				"x-mock-scenario": "200",
				"x-platform-csrf": "1",
			},
			query: more.query,
			body: more.requestBody,
		},
		response: {
			status: Number.parseInt(key.split(":")[1] ?? "", 10),
			headers: {
				"content-length": "1",
				"content-type": "application/json",
				"x-mock-scenario-key": key,
			},
			body,
		},
	};
}

const project = {
	kind: "project",
	id: ID,
	slug: "payments",
	owner_id: null,
	created_at: "2026-01-05T09:00:00Z",
	archived_at: null,
	grants: { [ID]: "2026-01-05T09:00:00Z" },
};
const LIST = interaction("GET /api/projects", "listProjects:200", {
	items: [project],
	next_cursor: "abc",
});
const UPDATE = interaction(
	`PATCH /api/projects/${ID}`,
	"updateProject:200",
	{
		...project,
		owner_id: ID,
		links: [ID],
		parent: { kind: "project", id: ID },
	},
	{ requestBody: { goals: "x" } },
);
const MISSING = interaction(
	"PATCH /api/projects/project-aexample0000000000000404",
	"updateProject:404",
	{ detail: "no" },
	{ requestBody: { goals: "x" } },
);
const INVALID = interaction(
	"PATCH /api/projects/not-an-id",
	"updateProject:422",
	{ detail: "bad" },
	{ requestBody: { goals: "x" } },
);
const READ = interaction(`GET /api/projects/${ID}`, "getProject:200", {});
const COMPLETE = [LIST, READ, UPDATE, MISSING, INVALID];

const descriptionsOf = (interactions: Interaction[]): string[] =>
	mergeInteractions(interactions, document).interactions.map(
		(item: { description: string }) => item.description,
	);
const only = (interactions: Interaction[], description: string) =>
	mergeInteractions(interactions, document).interactions.find(
		(item: { description: string }) => item.description === description,
	);
const DESCRIPTIONS = [
	"GET /api/projects -> 200",
	"GET /api/projects/{project_id} -> 200",
	"PATCH /api/projects/{project_id} -> 200",
	"PATCH /api/projects/{project_id} -> 404",
	"PATCH /api/projects/{project_id} -> 422",
];

test("an interaction is built from an allowlist", () => {
	assert.deepEqual(only(COMPLETE, "PATCH /api/projects/{project_id} -> 404"), {
		description: "PATCH /api/projects/{project_id} -> 404",
		providerStates: [{ name: "updateProject:404" }],
		request: {
			body: { goals: "x" },
			headers: { "content-type": "application/json", "x-platform-csrf": "1" },
			method: "PATCH",
			path: "/api/projects/project-aexample0000000000000404",
		},
		response: {
			body: { detail: "no" },
			headers: { "content-type": "application/json" },
			status: 404,
		},
	});
	const { consumer, provider, metadata } = mergeInteractions(
		COMPLETE,
		document,
	);
	assert.deepEqual(
		{ consumer, provider, metadata },
		{
			consumer: { name: "platform-ui" },
			provider: { name: "unified-api" },
			metadata: { pactSpecification: { version: "3.0.0" } },
		},
	);
});

test("a query becomes a list of values for each name", () => {
	const listed = {
		...LIST,
		request: { ...LIST.request, query: "tag=b%20c&limit=1&tag=a" },
	};
	const found = only([...COMPLETE.slice(1), listed], DESCRIPTIONS[0]);
	assert.deepEqual(found.request.query, { limit: ["1"], tag: ["b c", "a"] });
});

test("ids, times and cursors match by shape, everything else exactly", () => {
	const regex = (value: string) => ({
		combine: "AND",
		matchers: [{ match: "regex", regex: value }],
	});
	assert.match(project.created_at, new RegExp(DATE_TIME));
	// No rule for a slug, a null, an id without the pattern of an id, or a map.
	assert.deepEqual(only(COMPLETE, DESCRIPTIONS[0]).response.matchingRules, {
		body: {
			"$.items[0].created_at": regex(DATE_TIME),
			"$.items[0].id": regex(ID_PATTERN),
			"$.next_cursor": { combine: "AND", matchers: [{ match: "type" }] },
		},
	});
	assert.deepEqual(
		only(COMPLETE, "PATCH /api/projects/{project_id} -> 200").response
			.matchingRules.body,
		{
			"$.created_at": regex(DATE_TIME),
			"$.id": regex(ID_PATTERN),
			"$.links[0]": regex(ID_PATTERN),
			"$.owner_id": regex(ID_PATTERN),
			"$.parent.id": regex(ID_PATTERN),
		},
	);
	const closed = structuredClone(LIST);
	closed.response.body = {
		items: [{ kind: "tombstone", id: ID }],
		next_cursor: null,
	};
	assert.equal(
		only([...COMPLETE.slice(1), closed], DESCRIPTIONS[0]).response
			.matchingRules,
		undefined,
	);
});

test("a value that two schemas describe is refused", () => {
	const ambiguous = structuredClone(document);
	Object.assign(ambiguous.components.schemas.Project.properties, {
		slug: { anyOf: [{ type: "string" }, { type: "string", enum: ["a"] }] },
	});
	assert.throws(
		() => mergeInteractions(COMPLETE, ambiguous),
		/slug: more than one schema/,
	);
});

test("an empty request body is left out", () => {
	const empty = structuredClone(READ);
	empty.request.body = "";
	const found = only([LIST, empty, UPDATE, MISSING, INVALID], DESCRIPTIONS[1]);
	assert.equal(Object.hasOwn(found.request, "body"), false);
});

test("falsy JSON request bodies are preserved", () => {
	for (const body of [0, false, null]) {
		const item = structuredClone(UPDATE);
		item.request.body = body;
		const found = only([LIST, READ, item, MISSING, INVALID], DESCRIPTIONS[2]);
		assert.equal(Object.hasOwn(found.request, "body"), true);
		assert.equal(found.request.body, body);
	}
});

test("only a primary 2xx, 404 or 422 of an implemented route is kept", () => {
	const dropped = [
		interaction("GET /api/projects", "listProjects:200.paged", {}),
		interaction("GET /api/projects", "listProjects:401", {}),
		interaction("GET /api/projects", "listProjects:409", {}),
		interaction(`PATCH /api/projects/${ID}`, "updateProject:422.body", {}),
		interaction(`DELETE /api/projects/${ID}`, "deleteProject:204", undefined),
		interaction(`GET /api/projects/${ID}/file`, "download:200", "age"),
		interaction("POST /api/projects/import", "upload:201", {}),
	];
	assert.deepEqual(descriptionsOf([...dropped, ...COMPLETE]), DESCRIPTIONS);
});

test("a path belongs to the most literal template", () => {
	const literal = interaction("GET /api/projects/import", "getImport:200", {});
	assert.deepEqual(descriptionsOf([literal, ...COMPLETE]), DESCRIPTIONS);
});

test("a path without an operation is dropped with a warning", (t) => {
	const warn = t.mock.method(console, "warn", () => {});
	const legacy = interaction("GET /api/config", "x:200", {});
	assert.deepEqual(descriptionsOf([legacy, ...COMPLETE]), DESCRIPTIONS);
	assert.match(String(warn.mock.calls[0]?.arguments[0]), /GET \/api\/config/);
});

test("the order of the recordings does not matter, and repeats count once", () => {
	const text = (interactions: Interaction[]) =>
		JSON.stringify(mergeInteractions(interactions, document));
	const repeated = [...COMPLETE, ...COMPLETE].reverse();
	assert.equal(text(repeated), text(COMPLETE));
	assert.deepEqual(descriptionsOf(repeated), DESCRIPTIONS);
});

test("a recording that contradicts itself or the document is refused", () => {
	const other = structuredClone(UPDATE);
	other.request.body = { goals: "y" };
	assert.throws(
		() => descriptionsOf([...COMPLETE, other]),
		/PATCH \/api\/projects\/\{project_id\} -> 200: two different/,
	);

	const sameRequest = structuredClone(MISSING);
	sameRequest.request.path = UPDATE.request.path;
	assert.throws(
		() => descriptionsOf([LIST, READ, UPDATE, sameRequest, INVALID]),
		/updateProject:200 and updateProject:404 have the same request/,
	);

	const wrongKey = interaction("GET /api/projects", "updateProject:200", {});
	assert.throws(
		() => descriptionsOf([wrongKey]),
		/listProjects.*updateProject:200/,
	);

	const wrongStatus = structuredClone(LIST);
	wrongStatus.response.status = 201;
	assert.throws(() => descriptionsOf([wrongStatus]), /listProjects:200.*201/);

	const noKey = structuredClone(LIST);
	Object.assign(noKey.response.headers, { "x-mock-scenario-key": undefined });
	assert.throws(
		() => descriptionsOf([noKey]),
		/listProjects.*x-mock-scenario-key/,
	);
});

test("an interaction that an implemented route lacks is named", () => {
	assert.throws(
		() => descriptionsOf([LIST, READ, UPDATE]),
		/no recording of updateProject:404, updateProject:422$/,
	);
	assert.throws(() => descriptionsOf([]), /listProjects:200/);
	assert.throws(
		() => mergeInteractions([], { paths: {} }),
		/the contract has no interaction/,
	);
});

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "pacts-"));
after(() => fs.rmSync(tempDir, { recursive: true, force: true }));

test("the recordings of all test files become one file with sorted keys", () => {
	const fragments = path.join(tempDir, "fragments");
	for (const [file, interactions] of Object.entries({
		"b.test.ts": [LIST, READ, INVALID],
		"a.test.ts": [UPDATE, MISSING],
	})) {
		const directory = path.join(fragments, file);
		fs.mkdirSync(directory, { recursive: true });
		fs.writeFileSync(
			path.join(directory, "platform-ui-unified-api.json"),
			JSON.stringify({ interactions }),
		);
	}
	const text = merge(fragments, document);
	assert.ok(text.endsWith("}\n") && text.startsWith('{\n  "consumer"'));
	assert.deepEqual(
		JSON.parse(text),
		JSON.parse(JSON.stringify(mergeInteractions(COMPLETE, document))),
	);
	assert.ok(text.indexOf('"archived_at"') < text.indexOf('"created_at"'));
});

test("record writes the contract, and check only compares it", (t) => {
	const error = t.mock.method(console, "error", () => {});
	const file = path.join(tempDir, "new/pact.json");
	const first = () => "{}\n";
	const second = () => "[]\n";
	assert.equal(run("check", first, file), 1);
	assert.equal(fs.existsSync(file), false);

	assert.equal(run("record", first, file), 0);
	assert.equal(run("check", first, file), 0);
	assert.equal(run("check", second, file), 1);
	assert.equal(fs.readFileSync(file, "utf8"), "{}\n");
	for (const { arguments: args } of error.mock.calls) {
		assert.match(String(args[0]), /out of date/);
	}
	assert.equal(run("verify", first, file), 2);
	assert.equal(run(undefined, first, file), 2);
});

test("a failed test run gives no contract", () => {
	const recording = (result: object) => () => recordContract(() => result);
	assert.throws(recording({ status: 1 }), /the tests failed/);
	assert.throws(recording({ status: null }), /the tests failed/);
	assert.throws(recording({ error: new Error("no pnpm") }), /no pnpm/);
	assert.throws(recording({ status: 0 }), /no recording of .*getHealth:200/);
});

test("the folder with the recordings is removed", () => {
	let folder = "";
	const spawn = (
		_: string,
		__: string[],
		{ env }: { env: NodeJS.ProcessEnv },
	) => {
		folder = env.PACT_FRAGMENT_DIR ?? "";
		assert.ok(fs.existsSync(folder));
		return { status: 1 };
	};
	assert.throws(() => recordContract(spawn), /the tests failed/);
	assert.notEqual(folder, "");
	assert.equal(fs.existsSync(folder), false);
});

test("the command fails when the tests fail", () => {
	const bin = path.join(tempDir, "bin");
	fs.mkdirSync(bin);
	fs.writeFileSync(path.join(bin, "pnpm"), "#!/bin/sh\nexit 1\n", {
		mode: 0o755,
	});
	const { status, stderr } = spawnSync(process.execPath, [script, "check"], {
		encoding: "utf8",
		env: { ...process.env, PATH: bin },
	});
	assert.equal(status, 1);
	assert.match(stderr, /the tests failed/);
});
