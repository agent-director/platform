import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import type { HttpHandler } from "msw";
import { type OperationId, ROUTES } from "../contracts/routes.gen.ts";
import { legacyHandlers } from "./handlers/legacy.ts";
import { handlers } from "./handlers.ts";
import {
	examplePath,
	mockFetch,
	SCENARIO_KEY_HEADER,
	scenariosOf,
} from "./scenario.ts";
import { startMockServer } from "./testing.ts";

const uiRoot = path.resolve(import.meta.dirname, "../..");

startMockServer();

test("every operation has one handler, and only legacy routes have another", () => {
	const legacy = new Set<unknown>(legacyHandlers);
	const mocked = handlers
		.filter((handler) => !legacy.has(handler))
		.map(({ info }) => `${info.method} ${info.path}`);
	const operations = Object.values(ROUTES).map(
		({ method, mswPath }) => `${method} ${mswPath}`,
	);
	assert.deepEqual(mocked.sort(), operations.sort());
});

test("each file of contract handlers is tested as a whole", async () => {
	const folder = path.join(import.meta.dirname, "handlers");
	const tested: HttpHandler[] = [];
	for (const file of fs.readdirSync(folder)) {
		if (file.endsWith(".test.ts") || file === "legacy.ts") continue;
		const source = fs.readFileSync(
			path.join(folder, file.replace(".ts", ".test.ts")),
			"utf8",
		);
		const exported: Record<string, HttpHandler[]> = await import(
			path.join(folder, file)
		);
		for (const [name, group] of Object.entries(exported)) {
			assert.match(
				source,
				new RegExp(`^testHandlers\\(import\\.meta\\.filename, ${name}\\b`, "m"),
				file,
			);
			tested.push(...group);
		}
	}
	const legacy = new Set<unknown>(legacyHandlers);
	const untested = new Set(handlers.filter((handler) => !legacy.has(handler)));
	for (const handler of tested) untested.delete(handler);
	assert.deepEqual([...untested], []);
});

test("every operation answers as itself", async () => {
	for (const [id, { method }] of Object.entries(ROUTES)) {
		const url = examplePath(id as OperationId);
		const response = await mockFetch(url, { method });
		const key = response.headers.get(SCENARIO_KEY_HEADER);
		assert.ok(key?.startsWith(`${id}:`), `${id} is answered by ${key}`);
	}
});

// Not in admin-jobs.test.ts, because the recorder cannot read such a request.
test("uploadImportBundle refuses a broken multipart form", async () => {
	const type = "multipart/form-data; boundary=x";
	const response = await mockFetch(examplePath("uploadImportBundle"), {
		method: "POST",
		body: new Blob(["age"], { type }),
	});
	assert.equal(response.status, 422);
});

test("the scenarios cover every documented status", () => {
	const { paths } = JSON.parse(
		fs.readFileSync(
			path.join(
				uiRoot,
				"../../libs/contracts/openapi/unified-api.openapi.json",
			),
			"utf8",
		),
	) as {
		paths: Record<
			string,
			Record<string, { operationId: OperationId; responses: object }>
		>;
	};
	for (const operation of Object.values(paths).flatMap(Object.values)) {
		const statuses = scenariosOf(operation.operationId).map(
			(key) => key.split(".")[0],
		);
		assert.deepEqual(
			[...new Set(statuses)].sort(),
			Object.keys(operation.responses).sort(),
			operation.operationId,
		);
	}
});

test("the browser worker belongs to the installed version of MSW", () => {
	const msw = path.dirname(
		fs.realpathSync(path.join(uiRoot, "node_modules/msw/package.json")),
	);
	const worker = fs.readFileSync(
		path.join(uiRoot, "public/mockServiceWorker.js"),
		"utf8",
	);
	assert.ok(
		worker ===
			fs.readFileSync(path.join(msw, "lib/mockServiceWorker.js"), "utf8"),
		"run `mise exec -- pnpm --filter platform-ui exec msw init public --save`",
	);
});

test("GET /api/config returns model_list and router_settings", async () => {
	const res = await fetch("http://localhost/api/config");
	assert.equal(res.status, 200);
	const data = (await res.json()) as {
		model_list: unknown[];
		router_settings: Record<string, unknown>;
	};
	assert.ok(Array.isArray(data.model_list));
	assert.equal(typeof data.router_settings, "object");
});

test("GET /api/config/models is rejected as unhandled", async () => {
	await assert.rejects(fetch("http://localhost/api/config/models"));
});

test("POST /api/config enforces X-Requested-With CSRF header and creates PR", async () => {
	const csrfFail = await fetch("http://localhost/api/config", {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify({ config_yaml: "model_list: []" }),
	});
	assert.equal(csrfFail.status, 403);

	const badBody = await fetch("http://localhost/api/config", {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			"X-Requested-With": "XMLHttpRequest",
		},
		body: JSON.stringify({ config_yaml: "invalid: true" }),
	});
	assert.equal(badBody.status, 400);

	const okRes = await fetch("http://localhost/api/config", {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			"X-Requested-With": "XMLHttpRequest",
		},
		body: JSON.stringify({ config_yaml: "model_list: []" }),
	});
	assert.equal(okRes.status, 200);
	const prData = (await okRes.json()) as {
		status: string;
		url: string;
		pr_url?: string;
	};
	assert.equal(prData.status, "pr_created");
	const candidateUrl = prData.pr_url ?? prData.url;
	assert.ok(candidateUrl.startsWith("https://"));
});

const postConfig = (body: string) =>
	fetch("http://localhost/api/config", {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			"X-Requested-With": "XMLHttpRequest",
		},
		body,
	});

test("POST /api/config rejects bodies outside ConfigUpdateRequest with 422", async () => {
	for (const [body, type, loc] of [
		[
			JSON.stringify({ config_yaml: "model_list: []", extra: 1 }),
			"extra_forbidden",
			["body", "extra"],
		],
		["{}", "missing", ["body", "config_yaml"]],
		[
			JSON.stringify({ config_yaml: ["model_list"] }),
			"string_type",
			["body", "config_yaml"],
		],
	] as const) {
		const res = await postConfig(body);
		assert.equal(res.status, 422, body);
		const { detail } = (await res.json()) as {
			detail: Array<{ type: string; loc: string[] }>;
		};
		assert.equal(detail[0]?.type, type);
		assert.deepEqual(detail[0]?.loc, loc);
	}
	for (const body of ["not json", "null", "[]"]) {
		assert.equal((await postConfig(body)).status, 422, body);
	}
});

test("POST /api/config accepts only a top-level model_list that is a list", async () => {
	for (const [config_yaml, status] of [
		["model_list: nope", 400],
		["model_list:", 400],
		["model_list: {a: 1}", 400],
		["model_list:\n  a: 1", 400],
		["# model_list: []", 400],
		["other: model_list", 400],
		["nested:\n  model_list: []", 400],
		["model_list:\nother:\n  - a", 400],
		['{"model_list": "nope"}', 400],
		['{"nested": {"model_list": []}}', 400],
		['["model_list"]', 400],
		["", 400],
		['{"model_list": []}', 200],
		[JSON.stringify({ model_list: [{ model_name: "a" }] }, null, 2), 200],
		["model_list: [] # none", 200],
		["model_list:\n- model_name: a", 200],
		["model_list: # all\n  - model_name: a", 200],
		["model_list:\n# all\n- model_name: a", 200],
		["model_list: # all\r\n  # first\r\n  - model_name: a\r\n", 200],
		["model_list: # - a", 400],
		[
			"# models\nrouter_settings: {}\nmodel_list: # all\n\n  # first\n  - model_name: a\n",
			200,
		],
	] as const) {
		const res = await postConfig(JSON.stringify({ config_yaml }));
		assert.equal(res.status, status, config_yaml);
	}
});

test("POST /api/config does not validate YAML syntax", async () => {
	const config_yaml = "model_list: []\nfoo: [unclosed list";
	const res = await postConfig(JSON.stringify({ config_yaml }));
	assert.equal(res.status, 200);
});

test("POST /v1/chat/completions supports SSE stream and JSON completion", async () => {
	const sseRes = await fetch("http://localhost/v1/chat/completions", {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			"X-Requested-With": "XMLHttpRequest",
		},
		body: JSON.stringify({
			messages: [{ role: "user", content: "hello" }],
			stream: true,
		}),
	});
	assert.equal(sseRes.status, 200);
	assert.match(sseRes.headers.get("content-type") ?? "", /text\/event-stream/);
	const sseText = await sseRes.text();
	let assembled = "";
	for (const line of sseText.split("\n")) {
		if (line.startsWith("data: ") && line !== "data: [DONE]") {
			const parsed = JSON.parse(line.slice(6)) as {
				choices?: Array<{ delta?: { content?: string } }>;
			};
			if (parsed.choices?.[0]?.delta?.content) {
				assembled += parsed.choices[0].delta.content;
			}
		}
	}
	assert.equal(assembled, "Mock response");

	const jsonRes = await fetch("http://localhost/v1/chat/completions", {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			"X-Requested-With": "XMLHttpRequest",
		},
		body: JSON.stringify({
			messages: [{ role: "user", content: "hello" }],
			stream: false,
		}),
	});
	assert.equal(jsonRes.status, 200);
	const jsonData = (await jsonRes.json()) as {
		choices: Array<{ message: { content: string } }>;
	};
	assert.equal(jsonData.choices[0]?.message.content, "Mock response");
});
