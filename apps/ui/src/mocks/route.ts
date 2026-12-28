import { HttpResponse, type HttpResponseResolver, type PathParams } from "msw";
import { type OperationId, ROUTES } from "../contracts/routes.gen.ts";
import { requireCsrf } from "./csrf.ts";
import {
	exampleFor,
	SCENARIO_KEY_HEADER,
	SUCCESS_WITHOUT_EXAMPLE,
	scenarioFor,
} from "./scenario.ts";

interface RouteOptions {
	/** Return false to refuse the request with a 422. Read the body from a clone. */
	readonly accepts?: (request: Request) => Promise<boolean>;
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

/** The names of the path parameters that break their pattern, in path order. */
function invalidParams(operationId: OperationId, params: PathParams) {
	const { path, params: rules } = ROUTES[operationId];
	const names = Array.from(path.matchAll(/\{(\w+)\}/g), ([, name]) => name);
	const invalid = names.filter((name) => {
		const pattern = rules[name]?.pattern;
		if (!pattern) throw new Error(`${operationId}: no pattern for {${name}}`);
		return !new RegExp(pattern).test(String(params[name]));
	});
	return {
		invalid,
		onlyFirst: invalid.length === 1 && invalid[0] === names[0],
	};
}

/**
 * The mock of one operation of the API.
 *
 * It checks CSRF and the path parameters as the API does, and then answers with the
 * selected example. It does not check the query or a JSON body.
 */
export function contractRoute(
	operationId: OperationId,
	{ accepts, download }: RouteOptions = {},
): HttpResponseResolver {
	return async ({ request, params }) => {
		// Node aborts an upload that is still being sent when the answer is ready, and
		// the recording of the whole test file is lost with it.
		await request.clone().arrayBuffer();

		if (!requireCsrf(request)) return answer(operationId, "403");

		// The example describes a request whose first parameter alone is invalid.
		const { invalid, onlyFirst } = invalidParams(operationId, params);
		if (invalid.length > 0) {
			return answer(operationId, "422", onlyFirst ? "422" : "422.path");
		}
		if (accepts && !(await accepts(request))) {
			return answer(operationId, "422", "422.body");
		}

		const key = scenarioFor(operationId, request);
		if (key === "422") return answer(operationId, "422", "422.body");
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
