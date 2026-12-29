import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import { HttpResponse, http } from "msw";
import { setupServer } from "msw/node";
import { startRecording } from "./pact.ts";

const savedRecord = process.env.PACT_RECORD;
const savedFragmentDir = process.env.PACT_FRAGMENT_DIR;

function restoreEnv(): void {
	if (savedRecord === undefined) delete process.env.PACT_RECORD;
	else process.env.PACT_RECORD = savedRecord;
	if (savedFragmentDir === undefined) delete process.env.PACT_FRAGMENT_DIR;
	else process.env.PACT_FRAGMENT_DIR = savedFragmentDir;
}

afterEach(restoreEnv);

test("startRecording returns a no-op when PACT_RECORD is not 1", async () => {
	delete process.env.PACT_RECORD;
	delete process.env.PACT_FRAGMENT_DIR;
	const server = setupServer();
	const finish = startRecording(server, import.meta.filename);
	await finish();
});

test("startRecording throws when PACT_RECORD is 1 without PACT_FRAGMENT_DIR", () => {
	process.env.PACT_RECORD = "1";
	delete process.env.PACT_FRAGMENT_DIR;
	const server = setupServer();
	assert.throws(
		() => startRecording(server, import.meta.filename),
		/PACT_RECORD needs PACT_FRAGMENT_DIR/,
	);
});

test("startRecording rejects a test file outside apps/ui/src", () => {
	process.env.PACT_RECORD = "1";
	process.env.PACT_FRAGMENT_DIR = os.tmpdir();
	const server = setupServer();
	assert.throws(
		() =>
			startRecording(
				server,
				path.resolve(import.meta.dirname, "..", "..", "outside.test.ts"),
			),
		/must live under/,
	);
});

test("startRecording writes a pact fragment under the flattened test path", async () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "pact-unit-"));
	const server = setupServer(
		http.get("http://localhost/health", () =>
			HttpResponse.json({ status: "ok" }),
		),
	);
	try {
		process.env.PACT_RECORD = "1";
		process.env.PACT_FRAGMENT_DIR = dir;
		const testFile = path.join(
			import.meta.dirname,
			"handlers",
			"sample.test.ts",
		);
		const finish = startRecording(server, testFile);
		server.listen({ onUnhandledFrame: "error" });
		const response = await fetch("http://localhost/health");
		assert.equal(response.status, 200);
		await finish();

		const expectedDir = path.join(dir, "mocks-handlers-sample.test.ts");
		const files = readdirSync(expectedDir);
		assert.equal(files.length, 1);
		const pact = JSON.parse(
			readFileSync(path.join(expectedDir, files[0] as string), "utf8"),
		) as {
			consumer: { name: string };
			provider: { name: string };
			interactions: Array<{ request: { path: string } }>;
		};
		assert.equal(pact.consumer.name, "platform-ui");
		assert.equal(pact.provider.name, "unified-api");
		assert.equal(pact.interactions.length, 1);
		assert.equal(pact.interactions[0]?.request.path, "/health");
	} finally {
		server.close();
		rmSync(dir, { recursive: true, force: true });
	}
});
