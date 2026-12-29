const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/** True when an address has the origin of the page and carries no credentials. */
function isSameOrigin(address: string): boolean {
	if (!URL.canParse(address)) return false;
	const { origin, username, password } = new URL(address);
	return origin === location.origin && username === "" && password === "";
}

/**
 * Return whether a request passes the CSRF check of the mocks.
 *
 * An unsafe method needs `X-Platform-CSRF: 1`, which the contract requires. It also
 * needs a matching `Origin`, or a matching `Referer` when there is no `Origin`. The
 * contract does not state that part, and this function protects nothing.
 *
 * A browser writes both headers only when it sends a request to the network, after the
 * service worker, so a mock never sees them there. Only for that reason, a request
 * with neither is judged by `request.referrer`. In Node that is `about:client`, which
 * never matches. A real check must refuse a request with neither header.
 */
export function requireCsrf(request: Request): boolean {
	if (!UNSAFE_METHODS.has(request.method)) return true;
	if (request.headers.get("X-Platform-CSRF") !== "1") return false;
	return isSameOrigin(
		request.headers.get("Origin") ??
			request.headers.get("Referer") ??
			request.referrer,
	);
}
