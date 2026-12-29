import { type OperationId, ROUTES } from "../contracts/routes.gen.ts";
import { EXAMPLES } from "./examples.gen.ts";

/** Selects the scenario of one request. For development tools, not for pages. */
export const SCENARIO_HEADER = "x-mock-scenario";

/**
 * Labels an answer as `<operationId>:<label>`. The label is the scenario, except that a
 * 422 with another cause than an invalid first path parameter alone has `422.body`
 * or `422.path`.
 */
export const SCENARIO_KEY_HEADER = "x-mock-scenario-key";

/** The operations whose success has no JSON body and so no example. */
export const SUCCESS_WITHOUT_EXAMPLE: Readonly<
	Partial<Record<OperationId, "200" | "204">>
> = {
	declineInvitation: "204",
	deleteMember: "204",
	deleteModel: "204",
	deleteUserIdentity: "204",
	downloadExport: "200",
	inviteMember: "204",
	unbindProjectModel: "204",
	withdrawInvitation: "204",
};

const PROJECT_1 = "project-aexample0000000000000001";
const PROJECT_3 = "project-aexample0000000000000003";

/**
 * Values for path parameters. The valid ones name what the examples describe, and
 * `byOperation` holds the exceptions, so a request and its example belong together.
 * A check of the recorded contract must seed them, and must not seed the unknown ones.
 */
export const EXAMPLE_IDS = {
	valid: {
		project_id: PROJECT_1,
		user_id: "user-aexample0000000000000002",
		identity_id: "ident-aexample0000000000000011",
		job_id: "job-aexample0000000000000001",
		slug: "platform-default",
	} as Readonly<Record<string, string>>,
	byOperation: {
		acceptInvitation: { project_id: PROJECT_3 },
		cancelAdminJob: { job_id: "job-aexample0000000000000002" },
		declineInvitation: { project_id: PROJECT_3 },
		updateUser: { user_id: "user-aexample0000000000000003" },
	} as Readonly<Partial<Record<OperationId, Readonly<Record<string, string>>>>>,
	/** Well-formed values that no example has. The 404 of an operation uses them. */
	unknown: {
		project_id: "project-aexample0000000000000404",
		user_id: "user-aexample0000000000000404",
		identity_id: "ident-aexample0000000000000404",
		job_id: "job-aexample0000000000000404",
		slug: "no-such-model",
	} as Readonly<Record<string, string>>,
	/** `_path_values` in `contracts.export_api` has the same two values. */
	invalid: { id: "not-an-id", slug: "Bad_Slug" },
} as const;

const selected = new Map<OperationId, string>();

/** The scenarios of an operation: `<status>` or `<status>.<variant>`. */
export function scenariosOf(operationId: OperationId): string[] {
	const success = SUCCESS_WITHOUT_EXAMPLE[operationId];
	return [...(success ? [success] : []), ...Object.keys(EXAMPLES[operationId])];
}

/** The scenario that a mock uses when none is selected: the first success. */
export function defaultScenario(operationId: OperationId): string {
	const key = scenariosOf(operationId).find((name) => /^2\d\d$/.test(name));
	if (!key) throw new Error(`${operationId} has no example of a success`);
	return key;
}

/** Make the mock of an operation answer with this scenario until the next reset. */
export function setScenario(operationId: OperationId, key: string): void {
	if (!scenariosOf(operationId).includes(key)) {
		throw new Error(
			`${operationId} has no scenario "${key}", only ${scenariosOf(operationId).join(", ")}`,
		);
	}
	selected.set(operationId, key);
}

/** Forget every selected scenario. Call it in `afterEach`. */
export function resetScenarios(): void {
	selected.clear();
}

/** The scenario for a request: its header, else the selected one, else a success. */
export function scenarioFor(
	operationId: OperationId,
	request: Request,
): string {
	return (
		request.headers.get(SCENARIO_HEADER) ??
		selected.get(operationId) ??
		defaultScenario(operationId)
	);
}

/** The example body of a scenario. */
export function exampleFor(operationId: OperationId, key: string): unknown {
	if (!Object.hasOwn(EXAMPLES[operationId], key)) {
		throw new Error(`${operationId} has no example for "${key}"`);
	}
	return EXAMPLES[operationId][key];
}

/** The path of an operation, with the example ids in place of its parameters. */
export function examplePath(
	operationId: OperationId,
	values: Readonly<Record<string, string>> = {},
): string {
	const all: Readonly<Record<string, string>> = {
		...EXAMPLE_IDS.valid,
		...EXAMPLE_IDS.byOperation[operationId],
		...values,
	};
	return ROUTES[operationId].path.replaceAll(/\{(\w+)\}/g, (_, name) => {
		const value = all[name];
		if (value === undefined) {
			throw new Error(`${operationId}: EXAMPLE_IDS has no value for "${name}"`);
		}
		return encodeURIComponent(value);
	});
}

/**
 * `fetch` for tests. It sends the `Origin` of the page and, for an unsafe method, the
 * CSRF header. `json` becomes the request body.
 */
export function mockFetch(
	path: string,
	{ json, ...init }: RequestInit & { json?: unknown } = {},
): Promise<Response> {
	const headers = new Headers(init.headers);
	const setDefault = (name: string, value: string) => {
		if (!headers.has(name)) headers.set(name, value);
	};
	setDefault("Origin", location.origin);
	if (!["GET", "HEAD"].includes(init.method ?? "GET")) {
		setDefault("X-Platform-CSRF", "1");
	}
	if (json !== undefined) {
		setDefault("Content-Type", "application/json");
		init.body = JSON.stringify(json);
	}
	return fetch(new URL(path, location.origin), { ...init, headers });
}
