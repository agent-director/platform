// Drives the real page with react-dom. The app has no DOM test library, so this
// file has the few DOM members that react-dom uses, and compiles page.tsx with
// the SWC build that Next ships. Run: node --test src/app/page.test.ts
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { afterEach, beforeEach, mock, test } from "node:test";
import { fileURLToPath } from "node:url";
import { loadBindings, transformSync } from "next/dist/build/swc/index.js";

type Listener = (event: unknown) => void;

class FakeNode {
	nodeType: number;
	nodeName: string;
	nodeValue = "";
	namespaceURI = "http://www.w3.org/1999/xhtml";
	parentNode: FakeNode | null = null;
	childNodes: FakeNode[] = [];
	attributes = new Map<string, string>();
	listeners: Array<{ type: string; listener: Listener; capture: boolean }> = [];
	style: Record<string, unknown> = { setProperty() {} };
	disabled = false;
	type = "";
	name = "";
	defaultValue = "";
	#value = "";

	constructor(nodeType: number, nodeName: string) {
		this.nodeType = nodeType;
		this.nodeName = nodeName;
	}
	get tagName() {
		return this.nodeName;
	}
	get ownerDocument() {
		return fakeDocument;
	}
	get firstChild() {
		return this.childNodes[0] ?? null;
	}
	get value() {
		return this.#value;
	}
	set value(next: string) {
		this.#value = String(next);
	}
	get textContent(): string {
		return this.nodeType === 3
			? this.nodeValue
			: this.childNodes.map((child) => child.textContent).join("");
	}
	set textContent(text: string) {
		this.childNodes = [];
		if (text) this.appendChild(fakeDocument.createTextNode(text));
	}
	appendChild(child: FakeNode) {
		return this.insertBefore(child, null);
	}
	insertBefore(child: FakeNode, before: FakeNode | null) {
		child.parentNode?.removeChild(child);
		const index = before
			? this.childNodes.indexOf(before)
			: this.childNodes.length;
		this.childNodes.splice(index, 0, child);
		child.parentNode = this;
		return child;
	}
	removeChild(child: FakeNode) {
		this.childNodes = this.childNodes.filter((node) => node !== child);
		child.parentNode = null;
		return child;
	}
	setAttribute(name: string, value: string) {
		this.attributes.set(name, String(value));
		if (name === "disabled") this.disabled = true;
	}
	removeAttribute(name: string) {
		this.attributes.delete(name);
		if (name === "disabled") this.disabled = false;
	}
	hasAttribute(name: string) {
		return this.attributes.has(name);
	}
	addEventListener(
		type: string,
		listener: Listener,
		options?: boolean | { capture?: boolean },
	) {
		const capture = typeof options === "object" ? options.capture : options;
		this.listeners.push({ type, listener, capture: Boolean(capture) });
	}
	removeEventListener() {}
}

class FakeDocument extends FakeNode {
	defaultView = globalThis;
	oninput = null; // react-dom checks for this to detect input events
	activeElement = null;
	createElement(name: string) {
		return new FakeNode(1, name.toUpperCase());
	}
	createTextNode(text: string) {
		const node = new FakeNode(3, "#text");
		node.nodeValue = text;
		return node;
	}
}

const fakeDocument = new FakeDocument(9, "#document");
Object.assign(globalThis, {
	window: globalThis,
	document: fakeDocument,
	HTMLIFrameElement: class {},
	IS_REACT_ACT_ENVIRONMENT: true,
});

await loadBindings();
registerHooks({
	load(url, context, nextLoad) {
		if (!url.endsWith(".tsx")) return nextLoad(url, context);
		const source = nextLoad(url, { ...context, format: "module" }).source;
		const { code } = transformSync(String(source), {
			filename: fileURLToPath(url),
			jsc: {
				parser: { syntax: "typescript", tsx: true },
				transform: { react: { runtime: "automatic" } },
				target: "es2022",
			},
			module: { type: "es6" },
		});
		return { format: "module", source: code, shortCircuit: true };
	},
});

const { act, createElement } = await import("react");
const { createRoot } = await import("react-dom/client");
const { default: Dashboard } = await import("./page.tsx");

const encoder = new TextEncoder();
const realFetch = globalThis.fetch;
const realConsoleError = console.error;

let container: FakeNode;
let root: ReturnType<typeof createRoot>;
let configReply: PromiseWithResolvers<Response>;
let configPostReplies: Array<PromiseWithResolvers<Response>>;
let configPostHeaders: Headers[];
let chatReplies: Array<PromiseWithResolvers<Response>>;
let prompts: string[];
let chatHeaders: Headers[];
let alerts: string[];
const realAlert = globalThis.alert;

beforeEach(async () => {
	configReply = Promise.withResolvers();
	configPostReplies = [];
	configPostHeaders = [];
	chatReplies = [];
	prompts = [];
	chatHeaders = [];
	alerts = [];
	console.error = () => {};
	globalThis.alert = (message?: unknown) => {
		alerts.push(String(message ?? ""));
	};
	globalThis.fetch = (async (url: string, init?: RequestInit) => {
		if (url === "/api/config") {
			if (init?.method === "POST") {
				configPostHeaders.push(new Headers(init.headers));
				const reply = Promise.withResolvers<Response>();
				configPostReplies.push(reply);
				return reply.promise;
			}
			return configReply.promise;
		}
		assert.equal(url, "/v1/chat/completions");
		prompts.push(JSON.parse(String(init?.body)).messages[0].content);
		chatHeaders.push(new Headers(init?.headers));
		const reply = Promise.withResolvers<Response>();
		chatReplies.push(reply);
		return reply.promise;
	}) as typeof fetch;
	container = fakeDocument.createElement("div");
	root = createRoot(container as unknown as Element);
	await act(async () => root.render(createElement(Dashboard)));
});

afterEach(async () => {
	await act(async () => root.unmount());
	globalThis.fetch = realFetch;
	globalThis.alert = realAlert;
	console.error = realConsoleError;
});

function findAll(match: (node: FakeNode) => boolean, node = container) {
	const found: FakeNode[] = match(node) ? [node] : [];
	for (const child of node.childNodes) found.push(...findAll(match, child));
	return found;
}
function find(match: (node: FakeNode) => boolean) {
	const [node] = findAll(match);
	assert.ok(node);
	return node;
}
const editor = () => find((node) => node.nodeName === "TEXTAREA");
const chatInput = () => find((node) => node.nodeName === "INPUT");
const chatLog = () => find((node) => node.nodeName === "PRE").textContent;
const sendButton = () =>
	find((node) => node.nodeName === "BUTTON" && node.textContent === "Send");

/** Lets response streams, which take several turns, reach the page. */
const settle = () =>
	act(async () => {
		for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
	});

async function dispatch(target: FakeNode, type: string, init = {}) {
	const event = {
		type,
		target,
		bubbles: true,
		timeStamp: Date.now(),
		preventDefault() {},
		stopPropagation() {},
		...init,
	};
	await act(async () => {
		for (const capture of [true, false]) {
			for (const entry of container.listeners) {
				if (entry.type === type && entry.capture === capture) {
					entry.listener(event);
				}
			}
		}
	});
	await settle();
}
async function type(target: FakeNode, text: string) {
	// The prototype setter is what a browser uses, so React sees a user edit.
	Object.getOwnPropertyDescriptor(FakeNode.prototype, "value")?.set?.call(
		target,
		text,
	);
	await dispatch(target, "input");
}
const pressEnter = () => dispatch(chatInput(), "keydown", { key: "Enter" });

async function answer<T>(reply: PromiseWithResolvers<T> | undefined, value: T) {
	assert.ok(reply);
	reply.resolve(value);
	await settle();
}
const delta = (content: string) =>
	encoder.encode(
		`data: ${JSON.stringify({ choices: [{ delta: { content } }] })}\n\n`,
	);
const DONE = "data: [DONE]\n\n";
const completeReply = (content: string) =>
	new Response(new Blob([delta(content), DONE]));
function openStream() {
	let controller!: ReadableStreamDefaultController<Uint8Array>;
	const body = new ReadableStream<Uint8Array>({
		start(c) {
			controller = c;
		},
	});
	return { controller, response: new Response(body) };
}

test("the loaded configuration fills an untouched editor", async () => {
	await answer(configReply, Response.json({ model_list: [] }));
	assert.equal(editor().value, '{\n  "model_list": []\n}');
});

test("a slow configuration load keeps what the user typed", async () => {
	await type(editor(), "model_list: [mine]");
	await answer(configReply, Response.json({ model_list: [] }));
	assert.equal(editor().value, "model_list: [mine]");
});

test("a slow configuration load keeps an editor the user cleared", async () => {
	await type(editor(), "x");
	await type(editor(), "");
	await answer(configReply, Response.json({ model_list: [] }));
	assert.equal(editor().value, "");
});

test("a configuration error response is an alert, not editor content", async () => {
	const detail = "<b>Admin</b> privileges required";
	await answer(configReply, Response.json({ detail }, { status: 403 }));
	assert.equal(editor().value, "");
	const alert = find((node) => node.attributes.get("role") === "alert");
	assert.match(alert.textContent, /HTTP 403/);
	assert.ok(alert.textContent.includes(detail));
	assert.equal(findAll((node) => node.nodeName === "B").length, 0);
});

for (const [name, response, expected] of [
	[
		"API detail",
		() => Response.json({ detail: "<img src=x> no login" }, { status: 401 }),
		["HTTP 401", "<img src=x> no login"],
	],
	[
		"model service error",
		() => Response.json({ error: { message: "Bad key" } }, { status: 401 }),
		["HTTP 401", "Bad key"],
	],
	[
		"plain text",
		() => new Response("Internal Server Error", { status: 500 }),
		["HTTP 500", "Internal Server Error"],
	],
	[
		"empty gateway error",
		() => new Response(null, { status: 502, statusText: "Bad Gateway" }),
		["HTTP 502", "Bad Gateway"],
	],
	[
		"gateway HTML page",
		() =>
			new Response("<html><h1>nginx</h1></html>", {
				status: 503,
				statusText: "Service Unavailable",
				headers: { "Content-Type": "text/html" },
			}),
		["HTTP 503", "Service Unavailable"],
	],
] as Array<[string, () => Response, string[]]>) {
	test(`a chat HTTP error is shown and keeps the prompt: ${name}`, async () => {
		await type(chatInput(), "my prompt");
		await pressEnter();
		await answer(chatReplies[0], response());
		for (const text of expected) {
			assert.ok(chatLog().includes(text), `${text} in ${chatLog()}`);
		}
		assert.ok(!chatLog().includes("<h1>"));
		assert.equal(findAll((node) => node.nodeName === "IMG").length, 0);
		assert.equal(chatInput().value, "my prompt");

		await pressEnter();
		assert.deepEqual(prompts, ["my prompt", "my prompt"]);
	});
}

test("an error body that never ends does not hold back the error", async () => {
	mock.timers.enable({ apis: ["setTimeout"] });
	try {
		const { controller, response } = openStream();
		await type(chatInput(), "my prompt");
		await pressEnter();
		await answer(
			chatReplies[0],
			new Response(response.body, { status: 502, statusText: "Bad Gateway" }),
		);
		controller.enqueue(encoder.encode("upstream is down"));
		await settle();
		mock.timers.tick(1000);
		await settle();
		assert.match(chatLog(), /HTTP 502\): upstream is down\]/);
		assert.equal(chatInput().value, "my prompt");
		assert.equal(sendButton().disabled, false);
	} finally {
		mock.timers.reset();
	}
});

test("a failed chat request keeps a draft typed while it was pending", async () => {
	await type(chatInput(), "first");
	await pressEnter();
	await type(chatInput(), "draft");
	await answer(chatReplies[0], new Response("down", { status: 502 }));
	assert.equal(chatInput().value, "draft");
	assert.match(chatLog(), /User: first/);
});

test("a stream that breaks keeps the partial reply before the error", async () => {
	const { controller, response } = openStream();
	await type(chatInput(), "my prompt");
	await pressEnter();
	await answer(chatReplies[0], response);
	controller.enqueue(delta("partial"));
	await settle();
	controller.error(new Error("connection lost"));
	await settle();
	assert.match(chatLog(), /Assistant: partial\n?\[Error: connection lost\]\n$/);
	assert.equal(chatInput().value, "my prompt");
});

for (const [name, end, expected] of [
	[
		"error event",
		`data: ${JSON.stringify({ error: { message: "<img src=x> overloaded", code: "500" } })}\n\n${DONE}`,
		"<img src=x> overloaded",
	],
	[
		"error event without a message",
		'data: {"error": {"code": "500"}}\n\n',
		'{"code":"500"}',
	],
	[
		"error event without a final newline",
		'data: {"error": {"message": "overloaded"}}',
		"overloaded",
	],
	["no [DONE]", "", "ended before it was complete"],
]) {
	test(`a reply that fails while streaming shows an error: ${name}`, async () => {
		await type(chatInput(), "my prompt");
		await pressEnter();
		await answer(
			chatReplies[0],
			new Response(new Blob([delta("partial"), end])),
		);
		const [, error] =
			chatLog().match(/Assistant: partial\n\[Error: (.*)\]\n$/) ?? [];
		assert.ok(error?.includes(expected), chatLog());
		assert.equal(findAll((node) => node.nodeName === "IMG").length, 0);
		assert.equal(chatInput().value, "my prompt");
		assert.equal(sendButton().disabled, false);
	});
}

test("a final [DONE] without a newline completes the reply", async () => {
	await type(chatInput(), "hi");
	await pressEnter();
	await answer(
		chatReplies[0],
		new Response(new Blob([delta("reply"), DONE.trimEnd()])),
	);
	assert.equal(chatLog(), "\nUser: hi\nAssistant: reply\n");
});

test("a chat request sends the headers the API requires", async () => {
	await type(chatInput(), "hi");
	await pressEnter();
	assert.deepEqual(
		chatHeaders.map((headers) => Object.fromEntries(headers)),
		[
			{
				"content-type": "application/json",
				"x-platform-csrf": "1",
			},
		],
	);
});

test("a config PR submission sends X-Platform-CSRF and formats error envelopes", async () => {
	const submitButton = find(
		(node) =>
			node.nodeName === "BUTTON" && node.textContent === "Submit Config PR",
	);
	await dispatch(submitButton, "click");
	assert.deepEqual(
		configPostHeaders.map((headers) => Object.fromEntries(headers)),
		[
			{
				"content-type": "application/json",
				"x-platform-csrf": "1",
			},
		],
	);
	await answer(
		configPostReplies[0],
		new Response(
			JSON.stringify({
				detail: "CSRF verification failed",
				code: "csrf_failed",
			}),
			{ status: 403, headers: { "Content-Type": "application/json" } },
		),
	);
	assert.deepEqual(alerts, [
		"Config PR submission failed (HTTP 403): CSRF verification failed",
	]);
});

test("a second prompt waits until the current reply ends", async () => {
	const first = openStream();
	await type(chatInput(), "one");
	await pressEnter();
	await answer(chatReplies[0], first.response);
	first.controller.enqueue(delta("reply "));
	await settle();

	await type(chatInput(), "two");
	await pressEnter();
	assert.deepEqual(prompts, ["one"]);
	assert.equal(sendButton().disabled, true);
	assert.equal(chatInput().value, "two");

	first.controller.enqueue(delta("one"));
	first.controller.enqueue(encoder.encode(DONE));
	first.controller.close();
	await settle();
	assert.equal(sendButton().disabled, false);
	await dispatch(sendButton(), "click");
	await answer(chatReplies[1], completeReply("reply two"));
	assert.equal(
		chatLog(),
		"\nUser: one\nAssistant: reply one\n\nUser: two\nAssistant: reply two\n",
	);
	assert.equal(chatInput().value, "");
});

for (const [name, eol, space] of [
	["LF", "\n", " "],
	["CRLF", "\r\n", " "],
	["no space after data:", "\n", ""],
]) {
	test(`[DONE] ends the reply while the connection stays open: ${name}`, async () => {
		let cancelled = false;
		let controller!: ReadableStreamDefaultController<Uint8Array>;
		const body = new ReadableStream<Uint8Array>({
			start(c) {
				controller = c;
			},
			cancel() {
				cancelled = true;
			},
		});
		await type(chatInput(), "one");
		await pressEnter();
		await answer(chatReplies[0], new Response(body));
		controller.enqueue(delta("reply one"));
		// The marker counts only once its line is complete.
		controller.enqueue(encoder.encode(`data:${space}[DO`));
		await settle();
		assert.equal(sendButton().disabled, true);
		controller.enqueue(encoder.encode(`NE]${eol}${eol}`));
		await settle();
		assert.equal(sendButton().disabled, false);
		assert.equal(cancelled, true);

		await type(chatInput(), "two");
		await pressEnter();
		assert.deepEqual(prompts, ["one", "two"]);
		await answer(chatReplies[1], completeReply("reply two"));
		assert.equal(
			chatLog(),
			"\nUser: one\nAssistant: reply one\n\nUser: two\nAssistant: reply two\n",
		);
	});
}

test("characters split across stream chunks stay intact", async () => {
	const { controller, response } = openStream();
	await type(chatInput(), "hi");
	await pressEnter();
	await answer(chatReplies[0], response);
	for (const byte of delta("héllo 世界 🎉")) {
		controller.enqueue(Uint8Array.of(byte));
	}
	controller.enqueue(encoder.encode(DONE));
	controller.close();
	await settle();
	assert.equal(chatLog(), "\nUser: hi\nAssistant: héllo 世界 🎉\n");
});
