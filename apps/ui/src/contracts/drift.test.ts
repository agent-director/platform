import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { ROUTES } from "./routes.gen.ts";

const uiRoot = path.resolve(import.meta.dirname, "../..");
const EXAMPLES_FILE = "src/mocks/examples.gen.ts";
const GENERATED = [
	"src/contracts/api.d.ts",
	"src/contracts/index.ts",
	"src/contracts/routes.gen.ts",
	EXAMPLES_FILE,
];

const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), "contracts-"));

before(() => {
	execFileSync(
		process.execPath,
		["scripts/generate-contracts.mjs", "--out-root", outRoot],
		{ cwd: uiRoot },
	);
});

after(() => {
	fs.rmSync(outRoot, { recursive: true, force: true });
});

test("the generator writes only the files that are compared here", () => {
	const written = fs
		.readdirSync(outRoot, { recursive: true, withFileTypes: true })
		.filter((entry) => entry.isFile())
		.map((entry) =>
			path.relative(outRoot, path.join(entry.parentPath, entry.name)),
		);
	assert.deepEqual(written.sort(), [...GENERATED].sort());
});

for (const file of GENERATED) {
	test(`${file} matches the committed contracts`, () => {
		const fresh = fs.readFileSync(path.join(outRoot, file));
		const committed = fs.readFileSync(path.join(uiRoot, file));
		assert.ok(
			fresh.equals(committed),
			`${file} is out of date: run \`make contracts-export\` and commit the result`,
		);
	});
}

test("the example index stays below 2 MiB", () => {
	const { size } = fs.statSync(path.join(outRoot, EXAMPLES_FILE));
	assert.ok(size < 2 * 1024 * 1024, `${size} bytes`);
});

// A mistake in the generator would be in the committed files too, so comparing
// them cannot show it.
test("every route has its MSW path and a rule for each path parameter", () => {
	for (const [id, route] of Object.entries(ROUTES)) {
		const names = [...route.path.matchAll(/\{([^}]+)\}/g)].map(
			([, name]) => name,
		);
		const parts = route.mswPath
			.split("/")
			.map((part) => (part.startsWith(":") ? `{${part.slice(1)}}` : part));
		assert.equal(parts.join("/"), route.path, id);
		assert.deepEqual(Object.keys(route.params).sort(), names.sort(), id);
		for (const rule of Object.values(route.params)) {
			assert.ok(rule.pattern ?? rule.format, id);
		}
	}
});
