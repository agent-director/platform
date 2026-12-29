import assert from "node:assert/strict";
import { test } from "node:test";
import { examplePath, mockFetch, SCENARIO_KEY_HEADER } from "../scenario.ts";
import { testHandlers } from "../testing.ts";
import { adminJobHandlers } from "./admin-jobs.ts";

function bundleForm(part = "bundle"): FormData {
	const form = new FormData();
	form.set(part, new File(["age"], "bundle.tar.age"));
	return form;
}

testHandlers(import.meta.filename, adminJobHandlers, {
	createExport: {
		json: {
			recipient:
				"age1grhnukav5mpa5u3r8jzlka2d727fuzuq44xjy9q725yzchx9pspqvw7mn0",
		},
	},
	createImport: {
		json: {
			bundle_id: "bundle-aexample0000000000000001",
			expected_sha256: "b".repeat(64),
			merge: true,
		},
	},
	uploadImportBundle: { form: bundleForm },
});

test("uploadImportBundle needs a form with a file in the part `bundle`", async () => {
	const text = new FormData();
	text.set("bundle", "age");
	const cases = [
		[bundleForm("file"), "422.body"],
		[text, "422.body"],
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

test("downloadExport answers with a file", async () => {
	const response = await mockFetch(examplePath("downloadExport"));
	assert.equal(
		response.headers.get("content-type"),
		"application/octet-stream",
	);
	assert.equal(
		response.headers.get("content-disposition"),
		'attachment; filename="export-job-aexample0000000000000001.tar.age"',
	);
	assert.equal(response.headers.get("cache-control"), "no-store");
	assert.equal(response.headers.get("x-content-type-options"), "nosniff");
	assert.equal(await response.text(), "age");
});
