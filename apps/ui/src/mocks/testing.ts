import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, afterEach, before, test } from "node:test";
import type { HttpHandler } from "msw";
import type { operations } from "../contracts/api.d.ts";
import { type OperationId, ROUTES } from "../contracts/routes.gen.ts";
import { startRecording } from "./pact.ts";
import {
	defaultScenario,
	EXAMPLE_IDS,
	exampleFor,
	examplePath,
	mockFetch,
	resetScenarios,
	SCENARIO_KEY_HEADER,
	SUCCESS_WITHOUT_EXAMPLE,
	scenariosOf,
	setScenario,
} from "./scenario.ts";
import { server } from "./server.ts";

interface Operation {
	readonly operationId: OperationId;
	readonly parameters?: readonly {
		readonly in: string;
		readonly name: string;
		readonly required?: boolean;
	}[];
	readonly requestBody?: object;
	readonly responses: object;
}

const { paths } = JSON.parse(
	fs.readFileSync(
		path.resolve(
			import.meta.dirname,
			"../../../../libs/contracts/openapi/unified-api.openapi.json",
		),
		"utf8",
	),
) as { paths: Record<string, Record<string, Operation>> };

/** The operations as the OpenAPI document describes them. */
export const DOCUMENTED: ReadonlyMap<OperationId, Operation> = new Map(
	Object.values(paths)
		.flatMap((methods) => Object.values(methods))
		.map((operation) => [operation.operationId, operation]),
);

type JsonBody<Id extends OperationId> = operations[Id] extends {
	requestBody: { content: { "application/json": infer Body } };
}
	? Body
	: never;
type Query<Id extends OperationId> = operations[Id]["parameters"] extends {
	query?: infer Params;
}
	? Params
	: never;

/**
 * What a request needs besides its path. The recorded contract replays it against the
 * API, so it must be valid and fit the example of the success.
 */
type ExampleRequests = {
	readonly [Id in OperationId]?: {
		readonly json?: JsonBody<Id>;
		/** The body for the 404, if the body names what is missing. */
		readonly missing?: JsonBody<Id>;
		readonly form?: () => FormData;
		readonly query?: Query<Id>;
	};
};

/** The query string of a request; a list becomes one entry for each item. */
function queryString(query: object = {}): string {
	const params = new URLSearchParams();
	for (const [name, value] of Object.entries(query)) {
		for (const item of [value].flat()) params.append(name, String(item));
	}
	return params.size > 0 ? `?${params}` : "";
}

/** Start the mocks for a test file, and reset the scenarios after each test. */
export function startMockServer(recordedFile?: string): void {
	let finishRecording = async () => {};
	before(() => {
		if (recordedFile) finishRecording = startRecording(server, recordedFile);
		server.listen({ onUnhandledFrame: "error" });
	});
	afterEach(resetScenarios);
	after(async () => {
		try {
			await finishRecording();
		} finally {
			server.close();
		}
	});
}

function operationOf({ info }: HttpHandler): OperationId {
	for (const [id, route] of Object.entries(ROUTES)) {
		if (route.method === info.method && route.mswPath === info.path) {
			return id as OperationId;
		}
	}
	throw new Error(`no operation for ${info.method} ${info.path}`);
}

async function assertAnswer(
	response: Response,
	operationId: OperationId,
	key: string,
	label = key,
): Promise<void> {
	assert.equal(response.status, Number.parseInt(key, 10));
	assert.equal(
		response.headers.get(SCENARIO_KEY_HEADER),
		`${operationId}:${label}`,
	);
	if (key !== SUCCESS_WITHOUT_EXAMPLE[operationId]) {
		assert.deepEqual(await response.json(), exampleFor(operationId, key));
	} else if (key === "204") {
		assert.equal(await response.text(), "");
	}
}

/**
 * Test every scenario, the CSRF check and the path parameters of a handler file.
 *
 * Under `PACT_RECORD` these requests become the contract, so each scenario that can be
 * recorded is requested in one form only.
 */
export function testHandlers(
	testFile: string,
	handlers: readonly HttpHandler[],
	requests: ExampleRequests = {},
): void {
	startMockServer(testFile);

	for (const operationId of handlers.map(operationOf)) {
		const { method, params } = ROUTES[operationId];
		const names = Object.keys(params);
		const scenarios = scenariosOf(operationId);
		/** The path with a value in every parameter that breaks its pattern. */
		const badPath = examplePath(
			operationId,
			Object.fromEntries(names.map((name) => [name, "!"])),
		);
		const { json, missing, form, query } = requests[operationId] ?? {};
		const send = (
			path = examplePath(operationId),
			headers: Record<string, string> = {},
			body: unknown = json,
		) =>
			mockFetch(path + queryString(query), {
				method,
				headers,
				json: body,
				body: form?.(),
			});

		test(`${operationId} is requested with a body exactly when it has one`, () => {
			const hasBody = DOCUMENTED.get(operationId)?.requestBody !== undefined;
			assert.equal(json !== undefined || form !== undefined, hasBody);
		});

		test(`${operationId} is requested with every query value it needs`, () => {
			const absent = DOCUMENTED.get(operationId)?.parameters?.filter(
				(parameter) =>
					parameter.in === "query" &&
					parameter.required &&
					!Object.hasOwn(query ?? {}, parameter.name),
			);
			assert.deepEqual(absent ?? [], []);
		});

		test(`${operationId} answers with a success by default`, async () => {
			const key = defaultScenario(operationId);
			await assertAnswer(await send(), operationId, key);
		});

		for (const key of scenarios) {
			test(`${operationId} answers with the scenario ${key}`, async () => {
				setScenario(operationId, key);
				const last = key === "404" ? names.at(-1) : undefined;
				const unknown = last ? { [last]: EXAMPLE_IDS.unknown[last] } : {};
				const path = examplePath(operationId, unknown);
				const label = key === "422" ? "422.body" : key;
				const body = key === "404" ? missing : undefined;
				const response = await send(path, {}, body);
				const answered = scenarios.includes(label) ? label : key;
				await assertAnswer(response, operationId, answered, label);
			});
		}

		for (const name of names) {
			test(`${operationId} refuses an invalid ${name}`, async () => {
				const pattern = new RegExp(params[name]?.pattern ?? "");
				const { id, slug } = EXAMPLE_IDS.invalid;
				const invalid = pattern.test(id) ? slug : id;
				const path = examplePath(operationId, { [name]: invalid });
				const label = name === names[0] ? "422" : "422.path";
				setScenario(operationId, "404"); // the path is checked before the scenario
				await assertAnswer(await send(path), operationId, "422", label);
			});
		}

		if (names.length > 1) {
			test(`${operationId} refuses two invalid path parameters`, async () => {
				await assertAnswer(await send(badPath), operationId, "422", "422.path");
			});
		}

		if (method !== "GET") {
			test(`${operationId} refuses a request that fails the CSRF check`, async () => {
				const failures: Record<string, string>[] = [
					{ "X-Platform-CSRF": "" },
					{ Origin: "https://evil.example" },
				];
				for (const headers of failures) {
					// CSRF is checked before the path.
					for (const path of new Set([examplePath(operationId), badPath])) {
						const response = await send(path, headers);
						await assertAnswer(response, operationId, "403");
					}
				}
			});
		}
	}
}
