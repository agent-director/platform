import { HttpResponse, type HttpResponseResolver, type PathParams } from "msw";
import { type OperationId, ROUTES } from "../contracts/routes.gen.ts";
import { requireCsrf } from "./csrf.ts";
import {
	exampleFor,
	SCENARIO_KEY_HEADER,
	SUCCESS_WITHOUT_EXAMPLE,
	scenarioFor,
	scenariosOf,
} from "./scenario.ts";

interface RouteOptions {
	/** The status that refuses the body of a request. Read the body from a clone. */
	readonly refuse?: (request: Request) => Promise<"415" | "422" | undefined>;
	/** The body and headers of a success that is not JSON. */
	readonly download?: (params: PathParams) => {
		body: Uint8Array<ArrayBuffer>;
		headers: Record<string, string>;
	};
}

const headersFor = (operationId: OperationId, label: string) => ({
	[SCENARIO_KEY_HEADER]: `${operationId}:${label}`,
});

/**
 * Answer with an example. `label` is the scenario in the response header when it is
 * not `key`: a label with a suffix keeps the interaction out of the recorded contract.
 */
function answer(operationId: OperationId, key: string, label = key) {
	return HttpResponse.json(exampleFor(operationId, key) as object, {
		status: Number.parseInt(key, 10),
		headers: headersFor(operationId, label),
	});
}

/** Answer with the 422 of a query or a body. It is never recorded. */
function answerInvalidInput(operationId: OperationId) {
	const own = scenariosOf(operationId).includes("422.body");
	return answer(operationId, own ? "422.body" : "422", "422.body");
}

/**
 * The scenario label of a path with a value that breaks its pattern. The example is
 * about the first parameter alone, so every other case has a label with a suffix.
 */
function pathErrorLabel(operationId: OperationId, params: PathParams) {
	const { path, params: rules } = ROUTES[operationId];
	const names = Array.from(path.matchAll(/\{(\w+)\}/g), ([, name]) => name);
	const invalid = names.filter((name) => {
		const pattern = rules[name]?.pattern;
		if (!pattern) throw new Error(`${operationId}: no pattern for {${name}}`);
		return !new RegExp(pattern).test(String(params[name]));
	});
	if (invalid.length === 0) return undefined;
	return invalid.length === 1 && invalid[0] === names[0] ? "422" : "422.path";
}

/**
 * The mock of one operation of the API.
 *
 * It checks CSRF first and the path parameters second. Then it answers with the
 * selected example. It does not check the query or a JSON body.
 */
export function contractRoute(
	operationId: OperationId,
	{ refuse, download }: RouteOptions = {},
): HttpResponseResolver {
	return async ({ request, params }) => {
		// Node aborts an upload that is still being sent when the answer is ready, and
		// the recording of the whole test file is lost with it.
		await request.clone().arrayBuffer();

		if (!requireCsrf(request)) return answer(operationId, "403");

		const pathError = pathErrorLabel(operationId, params);
		if (pathError) return answer(operationId, "422", pathError);

		const key = (await refuse?.(request)) ?? scenarioFor(operationId, request);
		if (key === "422") return answerInvalidInput(operationId);
		if (key !== SUCCESS_WITHOUT_EXAMPLE[operationId]) {
			return answer(operationId, key);
		}
		const { body = null, headers } = download?.(params) ?? {};
		return new HttpResponse(body, {
			status: Number(key),
			headers: { ...headers, ...headersFor(operationId, key) },
		});
	};
}
