import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import type { HttpHandler } from "msw";
import { ROUTES } from "../contracts/routes.gen.ts";
import { legacyHandlers } from "./handlers/legacy.ts";
import { handlers } from "./handlers.ts";
import { examplePath, mockFetch, scenariosOf } from "./scenario.ts";
import { DOCUMENTED, startMockServer } from "./testing.ts";

const uiRoot = path.resolve(import.meta.dirname, "../..");

const legacy = new Set<unknown>(legacyHandlers);
const contractHandlers = handlers.filter((handler) => !legacy.has(handler));

startMockServer();

test("every operation has one handler, and only legacy routes have another", () => {
	const mocked = contractHandlers.map(
		({ info }) => `${info.method} ${info.path}`,
	);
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
				new RegExp(
					`^testHandlers\\(import\\.meta\\.filename, ${name}\\s*[,)]`,
					"m",
				),
				file,
			);
			tested.push(...group);
		}
	}
	const untested = new Set(contractHandlers);
	for (const handler of tested) untested.delete(handler);
	assert.deepEqual([...untested], []);
});

// Not in admin-jobs.test.ts, because the recorder cannot read these requests.
test("uploadImportBundle refuses a broken multipart form", async () => {
	for (const [type, status] of [
		["multipart/form-data", 400],
		["Multipart/Form-Data", 400],
		["multipart/form-data-x", 415],
	] as const) {
		const response = await mockFetch(examplePath("uploadImportBundle"), {
			method: "POST",
			headers: { "Content-Type": `${type}; boundary=x` },
			body: "age",
		});
		assert.equal(response.status, status, type);
	}
});

test("the scenarios cover every documented status", () => {
	for (const [operationId, { responses }] of DOCUMENTED) {
		const statuses = scenariosOf(operationId).map((key) => key.split(".")[0]);
		assert.deepEqual(
			[...new Set(statuses)].sort(),
			Object.keys(responses).sort(),
			operationId,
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
	await assert.rejects(
		fetch("http://localhost/api/config/models"),
		({ cause }: Error) => /onUnhandledFrame/.test(String(cause)),
	);
});

test("POST /api/config enforces X-Platform-CSRF header and creates PR", async () => {
	const csrfFail = await fetch("http://localhost/api/config", {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Origin: "http://localhost",
			"X-Requested-With": "XMLHttpRequest",
		},
		body: JSON.stringify({ config_yaml: "model_list: []" }),
	});
	assert.equal(csrfFail.status, 403);
	assert.deepEqual(await csrfFail.json(), {
		detail: "CSRF verification failed",
		code: "csrf_failed",
	});

	const badBody = await fetch("http://localhost/api/config", {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Origin: "http://localhost",
			"X-Platform-CSRF": "1",
		},
		body: JSON.stringify({ config_yaml: "invalid: true" }),
	});
	assert.equal(badBody.status, 400);
	const badBodyJson = (await badBody.json()) as {
		detail: string;
		code: string;
	};
	assert.deepEqual(Object.keys(badBodyJson).sort(), ["code", "detail"]);
	assert.equal(badBodyJson.code, "bad_request");
	assert.ok(badBodyJson.detail.length > 0);

	const okRes = await fetch("http://localhost/api/config", {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Origin: "http://localhost",
			"X-Platform-CSRF": "1",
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
			Origin: "http://localhost",
			"X-Platform-CSRF": "1",
		},
		body,
	});

test("POST /api/config rejects bodies outside ConfigUpdateRequest with 422", async () => {
	for (const [body, expectedDetail] of [
		[
			JSON.stringify({ config_yaml: "model_list: []", extra: 1 }),
			"<unknown field>: Extra inputs are not permitted",
		],
		["{}", "config_yaml: Field required"],
		[
			JSON.stringify({ config_yaml: ["model_list"] }),
			"config_yaml: Input should be a valid string",
		],
	] as const) {
		const res = await postConfig(body);
		assert.equal(res.status, 422, body);
		assert.deepEqual(await res.json(), {
			detail: expectedDetail,
			code: "validation_failed",
		});
	}
	for (const body of ["not json", "null", "[]"]) {
		const res = await postConfig(body);
		assert.equal(res.status, 422, body);
		const json = (await res.json()) as { detail: string; code: string };
		assert.equal(json.code, "validation_failed");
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

test("POST /v1/chat/completions requires X-Platform-CSRF header", async () => {
	const res = await fetch("http://localhost/v1/chat/completions", {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Origin: "http://localhost",
			"X-Requested-With": "XMLHttpRequest",
		},
		body: JSON.stringify({
			messages: [{ role: "user", content: "hello" }],
			stream: false,
		}),
	});
	assert.equal(res.status, 403);
	assert.deepEqual(await res.json(), {
		detail: "CSRF verification failed",
		code: "csrf_failed",
	});
});

test("POST /v1/chat/completions supports SSE stream and JSON completion", async () => {
	const sseRes = await fetch("http://localhost/v1/chat/completions", {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Origin: "http://localhost",
			"X-Platform-CSRF": "1",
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
			Origin: "http://localhost",
			"X-Platform-CSRF": "1",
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
