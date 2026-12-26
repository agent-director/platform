import { HttpResponse, http } from "msw";

if (typeof globalThis.location === "undefined") {
	Object.defineProperty(globalThis, "location", {
		value: new URL("http://localhost"),
		configurable: true,
		writable: true,
	});
}

export interface HealthContract {
	status: "ok";
}

export interface ModelConfigContract {
	model_list: Array<{ model_name: string }>;
	router_settings: Record<string, unknown>;
}

export interface ConfigUpdateRequestContract {
	config_yaml: string;
}

export interface ConfigUpdateResponseContract {
	status: "pr_created";
	url: string;
	pr_url?: string;
}

/** The errors FastAPI reports for a body that is not a ConfigUpdateRequest. */
function configRequestErrors(body: unknown) {
	if (typeof body !== "object" || body === null || Array.isArray(body)) {
		return [
			{
				type: "model_attributes_type",
				loc: ["body"],
				msg: "Input should be a valid dictionary or object to extract fields from",
				input: body,
			},
		];
	}
	const { config_yaml, ...extra } = body as Record<string, unknown>;
	const errors: Array<Record<string, unknown>> = [];
	if (config_yaml === undefined) {
		errors.push({
			type: "missing",
			loc: ["body", "config_yaml"],
			msg: "Field required",
			input: body,
		});
	} else if (typeof config_yaml !== "string") {
		errors.push({
			type: "string_type",
			loc: ["body", "config_yaml"],
			msg: "Input should be a valid string",
			input: config_yaml,
		});
	}
	for (const [name, input] of Object.entries(extra)) {
		errors.push({
			type: "extra_forbidden",
			loc: ["body", name],
			msg: "Extra inputs are not permitted",
			input,
		});
	}
	return errors;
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

export const handlers = [
	http.get("/health", () =>
		HttpResponse.json<HealthContract>({ status: "ok" }),
	),
	http.get("/api/config", () =>
		HttpResponse.json<ModelConfigContract>({
			model_list: [{ model_name: "claude-sonnet-5-5" }],
			router_settings: {},
		}),
	),
	http.post("/api/config", async ({ request }) => {
		if (request.headers.get("X-Requested-With") !== "XMLHttpRequest") {
			return HttpResponse.json(
				{ detail: "CSRF verification failed: Missing X-Requested-With header" },
				{ status: 403 },
			);
		}
		const body = await request.json().catch(() => null);
		const errors = configRequestErrors(body);
		if (errors.length > 0) {
			return HttpResponse.json({ detail: errors }, { status: 422 });
		}
		if (!hasModelList((body as ConfigUpdateRequestContract).config_yaml)) {
			return HttpResponse.json(
				{
					detail:
						"Invalid YAML provided: Configuration must contain a valid 'model_list'",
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
		if (request.headers.get("X-Requested-With") !== "XMLHttpRequest") {
			return HttpResponse.json(
				{ detail: "CSRF verification failed: Missing X-Requested-With header" },
				{ status: 403 },
			);
		}
		const body = (await request.json().catch(() => ({}))) as {
			stream?: boolean;
		};
		if (body.stream === false) {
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
