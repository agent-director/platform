import assert from "node:assert/strict";
import path from "node:path";
import { setupPactMswAdapter } from "@pactflow/pact-msw-adapter";
import type { SetupServer } from "msw/node";

const ignore = () => {};

/**
 * Record what the mocks answer in this test file, when `PACT_RECORD` is `1`.
 *
 * `scripts/merge-pacts.mjs` sets the variables and turns the recordings into the
 * contract. The adapter names its file after the consumer and the provider only, so
 * each test file writes to a folder of its own. Returns a function that writes the
 * recording. The merge fails when a required interaction is missing from it.
 */
export function startRecording(
	server: SetupServer,
	testFile: string,
): () => Promise<void> {
	if (process.env.PACT_RECORD !== "1") return async () => {};
	const fragmentDir = process.env.PACT_FRAGMENT_DIR;
	assert.ok(fragmentDir, "PACT_RECORD needs PACT_FRAGMENT_DIR");
	const adapter = setupPactMswAdapter({
		server,
		options: {
			consumer: "platform-ui",
			providers: { "unified-api": ["/api/", "/health"] },
			pactOutDir: path.join(fragmentDir, path.basename(testFile)),
			// The longest time between two events of MSW: a request found its handler, and
			// its answer was sent. The handler has already run by then. The adapter also
			// keeps the process alive for this long after the last request.
			timeout: 1000,
			logger: {
				debug: ignore,
				info: ignore,
				warn: ignore,
				error: ignore,
				groupCollapsed: ignore,
				groupEnd: ignore,
			},
		},
	});
	return async () => {
		adapter.verifyTest();
		await adapter.writeToFile();
	};
}
