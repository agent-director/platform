import assert from "node:assert/strict";
import { test } from "node:test";
import {
	examplePath,
	mockFetch,
	SCENARIO_HEADER,
	SCENARIO_KEY_HEADER,
} from "../scenario.ts";
import { testHandlers } from "../testing.ts";
import { adminJobHandlers } from "./admin-jobs.ts";

function bundleForm(part = "bundle"): FormData {
	const form = new FormData();
	form.set(part, new File(["age"], "bundle.tar.age"));
	return form;
}

const importOf = (bundle_id: string) => ({
	bundle_id,
	expected_sha256: "b".repeat(64),
	merge: true,
});

testHandlers(import.meta.filename, adminJobHandlers, {
	createExport: {
		json: {
			recipient:
				"age1grhnukav5mpa5u3r8jzlka2d727fuzuq44xjy9q725yzchx9pspqvw7mn0",
		},
	},
	createImport: {
		json: importOf("bundle-aexample0000000000000001"),
		missing: importOf("bundle-aexample0000000000000404"),
	},
	uploadImportBundle: { form: bundleForm },
});

test("uploadImportBundle needs a form with a file in the part `bundle`", async () => {
	const text = new FormData();
	text.set("bundle", "age");
	const cases = [
		[bundleForm("file"), "422.body"],
		[text, "422.body"],
		[new URLSearchParams({ bundle: "age" }), "415"],
		[new Blob(["age"], { type: "multipart/mixed; boundary=x" }), "415"],
		["age", "415"],
		[null, "415"],
	] as const;
	for (const [body, key] of cases) {
		const response = await mockFetch("/api/admin/import-bundles", {
			method: "POST",
			body,
		});
		assert.equal(response.status, Number.parseInt(key, 10));
		assert.equal(
			response.headers.get(SCENARIO_KEY_HEADER),
			`uploadImportBundle:${key}`,
		);
	}
});

test("an upload is checked after CSRF and before the scenario", async () => {
	const cases = [
		[{ "X-Platform-CSRF": "" }, "403"],
		[{ [SCENARIO_HEADER]: "201" }, "415"],
	] as const;
	for (const [headers, key] of cases) {
		const response = await mockFetch("/api/admin/import-bundles", {
			method: "POST",
			headers: { ...headers },
			body: "age",
		});
		const label = response.headers.get(SCENARIO_KEY_HEADER);
		assert.equal(label, `uploadImportBundle:${key}`);
	}
});

test("downloadExport answers with a file", async () => {
	const job = "job-aexample0000000000000007";
	const response = await mockFetch(
		examplePath("downloadExport", { job_id: job }),
	);
	assert.equal(
		response.headers.get("content-type"),
		"application/octet-stream",
	);
	assert.equal(
		response.headers.get("content-disposition"),
		`attachment; filename="export-${job}.tar.age"`,
	);
	assert.equal(response.headers.get("cache-control"), "no-store");
	assert.equal(response.headers.get("x-content-type-options"), "nosniff");
	assert.equal(await response.text(), "age");
});
