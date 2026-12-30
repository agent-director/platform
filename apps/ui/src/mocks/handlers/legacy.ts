import { HttpResponse, http } from "msw";
import { requireCsrf } from "../csrf.ts";

interface ModelConfigContract {
	model_list: Array<{ model_name: string }>;
	router_settings: Record<string, unknown>;
}

interface ConfigUpdateRequestContract {
	config_yaml: string;
}

interface ConfigUpdateResponseContract {
	status: "pr_created";
	url: string;
	pr_url?: string;
}

const CSRF_ERROR = {
	detail: "CSRF verification failed",
	code: "csrf_failed",
} as const;

/** The formatted validation detail the API reports for a body outside ConfigUpdateRequest. */
function configRequestErrorDetail(body: unknown): string | null {
	if (typeof body !== "object" || body === null || Array.isArray(body)) {
		return "Input should be an object";
	}
	const { config_yaml, ...extra } = body as Record<string, unknown>;
	const lines: string[] = [];
	if (config_yaml === undefined) {
		lines.push("config_yaml: Field required");
	} else if (typeof config_yaml !== "string") {
		lines.push("config_yaml: Input should be a valid string");
	}
	for (const _name of Object.keys(extra)) {
		lines.push("<unknown field>: Extra inputs are not permitted");
	}
	return lines.length > 0 ? lines.slice(0, 5).join("; ") : null;
}

/**
 * Shallow check that the top-level model_list is a "[...]" value or "- " items.
 * This mock does not validate YAML syntax, nor resolve aliases or non-JSON
 * "{...}" documents. JSON is handled because the page's editor starts with it.
 */
function hasModelList(configYaml: string) {
	try {
		return Array.isArray(JSON.parse(configYaml)?.model_list);
	} catch {
		return /^(["']?)model_list\1[ \t]*:\s+(?:#.*[\r\n]\s*)*(?:\[|-\s)/m.test(
			configYaml,
		);
	}
}

/** Routes of the prototype page that the route manifest leaves out. */
export const legacyHandlers = [
	http.get("/api/config", () =>
		HttpResponse.json<ModelConfigContract>({
			model_list: [{ model_name: "claude-sonnet-5-5" }],
			router_settings: {},
		}),
	),
	http.post("/api/config", async ({ request }) => {
		if (!requireCsrf(request)) {
			return HttpResponse.json(CSRF_ERROR, { status: 403 });
		}
		const body = await request
			.clone()
			.json()
			.catch(() => null);
		const errorDetail = configRequestErrorDetail(body);
		if (errorDetail !== null) {
			return HttpResponse.json(
				{ detail: errorDetail, code: "validation_failed" },
				{ status: 422 },
			);
		}
		if (!hasModelList((body as ConfigUpdateRequestContract).config_yaml)) {
			return HttpResponse.json(
				{
					detail:
						"Invalid YAML provided: Configuration must contain a valid 'model_list'",
					code: "bad_request",
				},
				{ status: 400 },
			);
		}
		return HttpResponse.json<ConfigUpdateResponseContract>({
			status: "pr_created",
			url: "https://github.com/agent-director/platform/pull/1",
		});
	}),
	http.post("/v1/chat/completions", async ({ request }) => {
		if (!requireCsrf(request)) {
			return HttpResponse.json(CSRF_ERROR, { status: 403 });
		}
		const body = (await request
			.clone()
			.json()
			.catch(() => ({}))) as {
			stream?: boolean;
		} | null;
		if (body?.stream === false) {
			return HttpResponse.json({
				id: "chatcmpl-mock",
				object: "chat.completion",
				choices: [
					{
						index: 0,
						message: { role: "assistant", content: "Mock response" },
						finish_reason: "stop",
					},
				],
			});
		}
		const ssePayload = [
			`data: ${JSON.stringify({
				id: "chatcmpl-mock",
				object: "chat.completion.chunk",
				choices: [
					{
						index: 0,
						delta: { role: "assistant", content: "Mock response" },
						finish_reason: "stop",
					},
				],
			})}`,
			"",
			"data: [DONE]",
			"",
			"",
		].join("\n");
		return new HttpResponse(ssePayload, {
			headers: { "Content-Type": "text/event-stream" },
		});
	}),
];
