import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

const uiRoot = path.resolve(import.meta.dirname, "..");

test("the glob of the test script finds the contract and handler tests", () => {
	const manifest = JSON.parse(
		fs.readFileSync(path.join(uiRoot, "package.json"), "utf8"),
	);
	const glob = /^node --test "([^"]+)"$/.exec(manifest.scripts.test)?.[1];
	assert.ok(glob, `unexpected test script: ${manifest.scripts.test}`);
	const files = fs.globSync(glob, { cwd: uiRoot });
	for (const directory of ["src/contracts/", "src/mocks/handlers/"]) {
		assert.ok(files.some((file) => file.startsWith(directory)));
	}
});
