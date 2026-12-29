import assert from "node:assert/strict";
import { test } from "node:test";
import { type OperationId, ROUTES } from "../contracts/routes.gen.ts";
import { EXAMPLES } from "./examples.gen.ts";
import {
	defaultScenario,
	EXAMPLE_IDS,
	exampleFor,
	examplePath,
	mockFetch,
	resetScenarios,
	SCENARIO_HEADER,
	setScenario,
} from "./scenario.ts";
import { startMockServer } from "./testing.ts";

startMockServer();

/** The value that `examplePath` gives a parameter. */
const exampleValue = (operationId: OperationId, name: string) =>
	examplePath(operationId).split("/")[
		ROUTES[operationId].path.split("/").indexOf(`{${name}}`)
	];
const idOf = (value: string) => new RegExp(`"${value.split("-")[0]}-[a-z]`);

const getMe = async (headers: Record<string, string> = {}) =>
	(await mockFetch("/api/me", { headers })).json();

test("a scenario holds until it is reset", async () => {
	setScenario("getMe", "200.observer");
	assert.deepEqual(await getMe(), EXAMPLES.getMe["200.observer"]);
	assert.deepEqual(await getMe(), EXAMPLES.getMe["200.observer"]);
	resetScenarios();
	assert.deepEqual(await getMe(), EXAMPLES.getMe["200"]);
});

test("a scenario changes only its own operation", async () => {
	setScenario("listUsers", "401");
	assert.deepEqual(await getMe(), EXAMPLES.getMe["200"]);
});

test("the header selects the scenario of one request", async () => {
	setScenario("getMe", "200.observer");
	const selected = await getMe({ [SCENARIO_HEADER]: "401" });
	assert.deepEqual(selected, EXAMPLES.getMe["401"]);
	assert.deepEqual(await getMe(), EXAMPLES.getMe["200.observer"]);
});

test("an unknown scenario is refused", async () => {
	assert.throws(
		() => setScenario("getMe", "200.nobody"),
		/getMe has no scenario/,
	);
	assert.throws(() => setScenario("deleteMember", "200"), /only 204, 401/);
	assert.throws(() => exampleFor("getMe", "500"), /no example for "500"/);
	assert.throws(() => exampleFor("getMe", "toString"), /no example/);
	const response = await mockFetch("/api/me", {
		headers: { [SCENARIO_HEADER]: "200.nobody" },
	});
	assert.equal(response.status, 500);
});

test("the default scenario is a success", () => {
	assert.equal(defaultScenario("getMe"), "200");
	assert.equal(defaultScenario("createUser"), "201");
	assert.equal(defaultScenario("createExport"), "202");
	assert.equal(defaultScenario("deleteMember"), "204");
});

test("a path names what its example describes", () => {
	const unnamed: string[] = [];
	for (const [id, { params }] of Object.entries(ROUTES)) {
		const operationId = id as OperationId;
		const example = EXAMPLES[operationId][defaultScenario(operationId)];
		if (!example) continue;
		const text = JSON.stringify(example);
		for (const [name, { pattern }] of Object.entries(params)) {
			const value = exampleValue(operationId, name);
			assert.match(value, new RegExp(pattern ?? ""), operationId);
			// An example can leave a parameter out, but it may not name another one.
			const kind = name === "slug" ? /"(slug|logical_model)":"/ : idOf(value);
			if (!kind.test(text)) unnamed.push(`${id} ${name}`);
			else assert.ok(text.includes(`"${value}"`), `${id}: ${value}`);
		}
	}
	assert.deepEqual(unnamed, [
		"getModelStatus slug",
		"linkUserIdentity user_id",
		"listMembers project_id",
		"listProjectModels project_id",
		"listUserIdentities user_id",
		"putMember project_id",
		"verifyUserIdentity user_id",
	]);
});

test("a person accepts and declines the same example invitation", () => {
	const project = (id: OperationId) => examplePath(id).split("/")[4];
	assert.equal(project("declineInvitation"), project("acceptInvitation"));
});

test("no example has an unknown id", () => {
	const text = JSON.stringify(EXAMPLES);
	assert.deepEqual(
		Object.keys(EXAMPLE_IDS.unknown).sort(),
		Object.keys(EXAMPLE_IDS.valid).sort(),
	);
	for (const value of Object.values(EXAMPLE_IDS.unknown)) {
		assert.ok(!text.includes(value), value);
	}
});

test("a path parameter without a value or a pattern is an error", async () => {
	const { params } = ROUTES.getProject;
	const missing = { project_id: undefined } as unknown as Record<
		string,
		string
	>;
	assert.throws(
		() => examplePath("getProject", missing),
		/getProject: .* no value for "project_id"/,
	);

	const { project_id } = params;
	const writable = params as Record<string, object | undefined>;
	writable.project_id = {};
	try {
		const response = await mockFetch(examplePath("getProject"));
		assert.equal(response.status, 500);
	} finally {
		writable.project_id = project_id;
	}
});
