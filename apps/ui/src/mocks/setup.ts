// MSW resolves a relative handler path against `location`, which Node does not have.
// Import this file before the handlers. In a browser it changes nothing.
if (typeof globalThis.location === "undefined") {
	Object.defineProperty(globalThis, "location", {
		value: new URL("http://localhost"),
		configurable: true,
		writable: true,
	});
}
