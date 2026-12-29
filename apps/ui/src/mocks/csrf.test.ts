import assert from "node:assert/strict";
import { test } from "node:test";
import "./setup.ts";
import { requireCsrf } from "./csrf.ts";

const own = "http://localhost";
const foreign = "https://evil.example";

const passes = (headers: Record<string, string>, init: RequestInit = {}) =>
	requireCsrf(
		new Request(`${own}/api/users`, {
			method: "POST",
			headers: { "X-Platform-CSRF": "1", ...headers },
			...init,
		}),
	);

/** The address of the page with credentials in it. */
const withUserinfo = (part: "username" | "password") =>
	Object.assign(new URL(own), { [part]: "x" }).href;

test("an unsafe method needs the header with the value 1", () => {
	for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
		assert.equal(passes({ Origin: own }, { method }), true, method);
		const headers = { Origin: own, "X-Requested-With": "XMLHttpRequest" };
		assert.equal(passes({}, { method, headers }), false, method);
	}
	for (const value of ["", "0", "true", "1, 1"]) {
		assert.equal(passes({ Origin: own, "X-Platform-CSRF": value }), false);
	}
});

test("a safe method needs nothing", () => {
	for (const method of ["GET", "HEAD", "OPTIONS"]) {
		const request = new Request(`${own}/api/users`, { method });
		assert.equal(requireCsrf(request), true, method);
	}
});

test("an Origin must match in scheme, host and port", () => {
	assert.equal(passes({ Origin: "http://localhost:80" }), true);
	for (const origin of [
		foreign,
		"https://localhost",
		"http://localhost:3000",
		"http://localhost.evil.example",
		"null",
		"",
	]) {
		assert.equal(passes({ Origin: origin }), false, origin);
		assert.equal(passes({ Origin: origin, Referer: `${own}/` }), false, origin);
	}
});

test("a Referer counts only without an Origin", () => {
	assert.equal(passes({ Referer: `${own}/projects?tab=1` }), true);
	assert.equal(passes({ Origin: own, Referer: `${foreign}/` }), true);
	for (const referer of [
		`${foreign}/`,
		`${foreign}/?next=${own}`,
		withUserinfo("username"),
		withUserinfo("password"),
		"not a url",
		"",
	]) {
		assert.equal(passes({ Referer: referer }), false, referer);
	}
});

test("without both headers the referrer of the request counts, as in a browser", () => {
	assert.equal(passes({}), false);
	assert.equal(passes({}, { referrer: `${own}/projects` }), true);
	assert.equal(passes({}, { referrer: `${foreign}/` }), false);
	assert.equal(passes({}, { referrer: "" }), false);
	assert.equal(passes({ Referer: "" }, { referrer: `${own}/` }), false);
	assert.equal(passes({ Origin: foreign }, { referrer: `${own}/` }), false);
});
