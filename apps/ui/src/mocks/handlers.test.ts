import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { server } from "./server.ts";

before(() => {
	server.listen({ onUnhandledFrame: "error" });
});

after(() => {
	server.close();
});

test("GET /health returns ok status", async () => {
	const res = await fetch("http://localhost/health");
	assert.equal(res.status, 200);
	assert.deepEqual(await res.json(), { status: "ok" });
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

// The test script runs only this file. The page tests replace DOM globals and
// fetch, so they get their own process.
test("the page tests pass", () => {
	const { NODE_TEST_CONTEXT: _, ...env } = process.env;
	const page = fileURLToPath(new URL("../app/page.test.ts", import.meta.url));
	const run = spawnSync(process.execPath, ["--test", page], {
		encoding: "utf8",
		env: env as NodeJS.ProcessEnv,
		timeout: 60_000,
	});
	assert.equal(run.status, 0, `${run.error ?? ""}\n${run.stdout}${run.stderr}`);
	assert.match(run.stdout, /pass [1-9]/);
});
