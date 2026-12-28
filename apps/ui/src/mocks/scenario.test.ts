import assert from "node:assert/strict";
import { test } from "node:test";
import { type OperationId, ROUTES } from "../contracts/routes.gen.ts";
import { EXAMPLES } from "./examples.gen.ts";
import {
	defaultScenario,
	exampleFor,
	examplePath,
	mockFetch,
	resetScenarios,
	SCENARIO_HEADER,
	setScenario,
} from "./scenario.ts";
import { startMockServer } from "./testing.ts";

startMockServer();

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
	let compared = 0;
	for (const [id, { path, params }] of Object.entries(ROUTES)) {
		const operationId = id as OperationId;
		const example = EXAMPLES[operationId][defaultScenario(operationId)];
		const text = JSON.stringify(example ?? null);
		const segments = examplePath(operationId).split("/");
		for (const [name, { pattern }] of Object.entries(params)) {
			const value = segments[path.split("/").indexOf(`{${name}}`)] ?? "";
			assert.match(value, new RegExp(pattern ?? ""), operationId);
			// An example can leave a parameter out, but it may not name another one.
			const kind = name === "slug" ? `"slug":"` : `"${value.split("-")[0]}-`;
			if (!text.includes(kind)) continue;
			assert.ok(text.includes(`"${value}"`), `${operationId}: ${value}`);
			compared += 1;
		}
	}
	assert.ok(compared > 10, `${compared}`);
});
