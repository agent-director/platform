// MSW and the mocks read `location` when they handle a request, and Node has none.
// `server.ts` imports this file. In a browser it changes nothing.
if (typeof globalThis.location === "undefined") {
	Object.defineProperty(globalThis, "location", {
		value: new URL("http://localhost"),
		configurable: true,
		writable: true,
	});
}
