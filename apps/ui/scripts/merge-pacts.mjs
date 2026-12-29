// Turns what the mocks answer in the tests into the contract of the web interface.
//
// Usage: node scripts/merge-pacts.mjs record|check
// Both run the tests with recording on and merge the recordings. `record` writes the
// result to pacts/platform-ui-unified-api.json; `check` compares it with that file.
//
// The output of the adapter cannot be verified as it is: it has request ids as
// descriptions, no provider states and volatile headers. So each interaction is built
// again from an allowlist. The rules are in docs/adr/007-contracts-first-api.md.
import { spawnSync } from "node:child_process";
import {
	existsSync,
	globSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const uiRoot = path.resolve(import.meta.dirname, "..");
const pactPath = path.join(uiRoot, "pacts/platform-ui-unified-api.json");
const documentPath = path.resolve(
	uiRoot,
	"../../libs/contracts/openapi/unified-api.openapi.json",
);

const KEY_HEADER = "x-mock-scenario-key";
const RECORDED_STATUS = /^(2\d\d|404|422)$/;
const REQUEST_HEADERS = ["content-type", "x-platform-csrf"];
const RESPONSE_HEADERS = ["content-type"];
/** The end of the pattern of every id. test_openapi_export.py holds the ids to it. */
const ID_PATTERN_END = "-[a-z][a-z0-9]{23}$";
const DATE_TIME =
	"^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d+)?(Z|[+-]\\d{2}:\\d{2})$";

const readJson = (file) => JSON.parse(readFileSync(file, "utf8"));

// Code-unit order, which does not depend on the locale.
const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function sortKeys(value) {
	if (Array.isArray(value)) return value.map(sortKeys);
	if (value === null || typeof value !== "object") return value;
	return Object.fromEntries(
		Object.entries(value)
			.filter(([, item]) => item !== undefined)
			.sort(([a], [b]) => compare(a, b))
			.map(([key, item]) => [key, sortKeys(item)]),
	);
}

/** Every operation with its path as a regular expression, the most literal first. */
function readOperations(document) {
	return Object.entries(document.paths)
		.flatMap(([template, methods]) =>
			Object.entries(methods).map(([method, operation]) => ({
				template,
				method: method.toUpperCase(),
				regex: new RegExp(
					`^${template
						.split(/\{\w+\}/)
						.map(RegExp.escape)
						.join("[^/]+")}$`,
				),
				paramCount: template.split("{").length - 1,
				...operation,
			})),
		)
		.sort(
			(a, b) => a.paramCount - b.paramCount || compare(a.template, b.template),
		);
}

/** Whether the interactions of an operation belong in the contract at all. */
function isRecorded(operation) {
	const isJson = ({ content = {} }) =>
		Object.keys(content).every((type) => type === "application/json");
	return (
		operation["x-status"] === "implemented" &&
		isJson(operation.requestBody ?? {}) &&
		Object.values(operation.responses).every(isJson)
	);
}

function resolve(schema, document) {
	if (!schema.$ref) return schema;
	const name = schema.$ref.split("/").at(-1);
	return resolve(document.components.schemas[name], document);
}

/**
 * Whether a branch of an `anyOf` or `oneOf` can describe a text, a list or an object.
 * No other value has a matching rule, so for those the answer is no. Two branches with
 * objects are told apart by their constant properties.
 */
function describesValue(branch, value, document) {
	const schema = resolve(branch, document);
	const branches = schema.anyOf ?? schema.oneOf;
	if (branches) {
		return branches.some((item) => describesValue(item, value, document));
	}
	if (typeof value === "string") return schema.type === "string";
	if (Array.isArray(value)) return schema.type === "array";
	return (
		typeof value === "object" &&
		schema.type === "object" &&
		Object.entries(schema.properties ?? {}).every(
			([name, property]) =>
				!("const" in property) || property.const === value[name],
		)
	);
}

/**
 * Collect the matching rules for a response body. Ids, times and cursors come from the
 * server, so they verify by shape. Every other recorded value must be equal, also the
 * recorded entries of a map, which this does not enter. Pact ignores additional fields
 * and additional keys of a map.
 */
function matchingRules(schema, value, document, location = "$") {
	if (value === null || value === undefined) return [];
	const rule = (matcher) => [
		[location, { combine: "AND", matchers: [matcher] }],
	];
	if (schema["x-cursor"]) return rule({ match: "type" });
	const { anyOf, oneOf, format, items, pattern, properties } = resolve(
		schema,
		document,
	);
	const branches = anyOf ?? oneOf;
	if (branches) {
		const fitting = branches.filter((item) =>
			describesValue(item, value, document),
		);
		if (fitting.length > 1) {
			throw new Error(`${location}: more than one schema describes the value`);
		}
		return fitting.flatMap((item) =>
			matchingRules(item, value, document, location),
		);
	}
	if (typeof value === "string") {
		if (format === "date-time")
			return rule({ match: "regex", regex: DATE_TIME });
		if (pattern?.endsWith(ID_PATTERN_END)) {
			return rule({ match: "regex", regex: pattern });
		}
		return [];
	}
	if (Array.isArray(value)) {
		return value.flatMap((item, index) =>
			matchingRules(items ?? {}, item, document, `${location}[${index}]`),
		);
	}
	return Object.entries(properties ?? {}).flatMap(([name, property]) =>
		matchingRules(property, value[name], document, `${location}.${name}`),
	);
}

const pick = (headers, names) =>
	Object.fromEntries(
		names.filter((name) => headers[name]).map((name) => [name, headers[name]]),
	);

/** `limit=1&tag=a&tag=b` as `{limit: ["1"], tag: ["a", "b"]}`. */
function queryValues(query) {
	const params = new URLSearchParams(query);
	const names = [...params.keys()];
	return names.length > 0
		? Object.fromEntries(names.map((name) => [name, params.getAll(name)]))
		: undefined;
}

function buildInteraction({ request, response }, operation, document) {
	const { template, method, operationId } = operation;
	const { status } = response;
	const schema =
		operation.responses[status].content?.["application/json"]?.schema;
	const rules = schema ? matchingRules(schema, response.body, document) : [];
	return {
		description: `${method} ${template} -> ${status}`,
		providerStates: [{ name: `${operationId}:${status}` }],
		request: {
			method,
			path: request.path,
			query: queryValues(request.query),
			headers: pick(request.headers, REQUEST_HEADERS),
			body: request.body === "" ? undefined : request.body,
		},
		response: {
			status,
			headers: pick(response.headers, RESPONSE_HEADERS),
			body: response.body,
			matchingRules:
				rules.length > 0 ? { body: Object.fromEntries(rules) } : undefined,
		},
	};
}

/** The scenario keys that the contract must have for an operation. */
function requiredKeys({ operationId, paramCount, responses }) {
	return Object.keys(responses)
		.filter((status) => RECORDED_STATUS.test(status))
		.filter((status) => status !== "422" || paramCount > 0)
		.map((status) => `${operationId}:${status}`);
}

/** Build the contract from recorded interactions and the OpenAPI document. */
export function mergeInteractions(recorded, document) {
	const operations = readOperations(document);
	const merged = new Map();
	for (const interaction of recorded) {
		const { request, response } = interaction;
		const operation = operations.find(
			({ method, regex }) =>
				method === request.method && regex.test(request.path),
		);
		if (!operation) {
			console.warn(
				`left out, not in the OpenAPI document: ${request.method} ${request.path}`,
			);
			continue;
		}
		const { operationId } = operation;
		const key = response.headers[KEY_HEADER];
		if (!key?.startsWith(`${operationId}:`)) {
			throw new Error(
				`${operationId}: the ${KEY_HEADER} header is ${key ?? "missing"}`,
			);
		}
		// A key with a suffix is a further example, or a 422 with another cause than
		// an invalid first path parameter alone.
		const status = key.slice(operationId.length + 1);
		if (!isRecorded(operation) || !RECORDED_STATUS.test(status)) continue;
		if (Number(status) !== response.status) {
			throw new Error(`${key} was answered with ${response.status}`);
		}
		const built = sortKeys(buildInteraction(interaction, operation, document));
		const previous = merged.get(key)?.built;
		if (previous && JSON.stringify(previous) !== JSON.stringify(built)) {
			throw new Error(`${built.description}: two different recordings`);
		}
		merged.set(key, { built, operation, status });
	}

	const requests = new Map();
	for (const [key, { built }] of merged) {
		const request = JSON.stringify(built.request);
		const other = requests.get(request);
		if (other) throw new Error(`${other} and ${key} have the same request`);
		requests.set(request, key);
	}

	const missing = operations
		.filter(isRecorded)
		.flatMap(requiredKeys)
		.filter((key) => !merged.has(key));
	if (missing.length > 0) {
		throw new Error(`no recording of ${missing.sort(compare).join(", ")}`);
	}
	if (merged.size === 0) {
		throw new Error("the contract has no interaction, so it proves nothing");
	}
	return {
		consumer: { name: "platform-ui" },
		interactions: [...merged.values()]
			.sort(
				(a, b) =>
					compare(a.operation.template, b.operation.template) ||
					compare(a.operation.method, b.operation.method) ||
					compare(a.status, b.status),
			)
			.map(({ built }) => built),
		metadata: { pactSpecification: { version: "3.0.0" } },
		provider: { name: "unified-api" },
	};
}

/** Merge the recordings of all test files, one folder each, into the contract. */
export function merge(fragmentDir, document = readJson(documentPath)) {
	const recorded = globSync("*/*.json", { cwd: fragmentDir })
		.sort(compare)
		.flatMap((file) => readJson(path.join(fragmentDir, file)).interactions);
	return `${JSON.stringify(mergeInteractions(recorded, document), null, 2)}\n`;
}

/** Run the tests with recording on and return the contract. */
export function recordContract(spawn = spawnSync) {
	const fragmentDir = mkdtempSync(path.join(tmpdir(), "pacts-"));
	try {
		const { status, error } = spawn(
			"pnpm",
			["--fail-if-no-match", "--filter", "platform-ui", "run", "test"],
			{
				cwd: uiRoot,
				stdio: "inherit",
				env: {
					...process.env,
					PACT_RECORD: "1",
					PACT_FRAGMENT_DIR: fragmentDir,
				},
			},
		);
		if (error) throw error;
		if (status !== 0) throw new Error("the tests failed, so nothing is merged");
		return merge(fragmentDir);
	} finally {
		rmSync(fragmentDir, { recursive: true, force: true });
	}
}

/** Run the command and return its exit code. */
export function run(mode, record = recordContract, file = pactPath) {
	if (mode !== "record" && mode !== "check") {
		console.error("usage: node scripts/merge-pacts.mjs record|check");
		return 2;
	}
	try {
		const contract = record();
		if (mode === "record") {
			mkdirSync(path.dirname(file), { recursive: true });
			writeFileSync(file, contract);
		} else if (!existsSync(file) || readFileSync(file, "utf8") !== contract) {
			throw new Error(
				"apps/ui/pacts is out of date: run `mise exec -- pnpm exec nx run ui:pact-record` and commit the result",
			);
		}
		return 0;
	} catch (error) {
		console.error(error.message);
		return 1;
	}
}

if (import.meta.main) process.exitCode = run(process.argv[2]);
