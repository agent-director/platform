"use client";

import { useEffect, useRef, useState } from "react";

interface WorkflowSummary {
	id: string;
	state: string;
}

const ERROR_BODY_TIMEOUT_MS = 1000;

/** Reads what arrives in time: a gateway may never end the body of an error. */
async function readErrorBody(res: Response) {
	const reader = res.body?.getReader();
	if (!reader) return "";
	const decoder = new TextDecoder();
	let text = "";
	// Cancelling ends the pending read.
	const timer = setTimeout(
		() => reader.cancel().catch(() => {}),
		ERROR_BODY_TIMEOUT_MS,
	);
	try {
		while (true) {
			const { done, value } = await reader.read();
			if (done) break;
			text += decoder.decode(value, { stream: true });
		}
	} catch {
		// Keep what arrived before the connection broke.
	} finally {
		clearTimeout(timer);
	}
	return text;
}

const detailText = (detail: unknown) =>
	typeof detail === "string" ? detail : JSON.stringify(detail);

/** Describes a failed response as plain text. Render it only as a text node. */
async function describeHttpError(action: string, res: Response) {
	const body = (await readErrorBody(res)).trim();
	let reason = body;
	try {
		const data = JSON.parse(body);
		const detail = data?.detail ?? data?.error?.message ?? data?.error;
		if (detail) reason = detailText(detail);
	} catch {
		// The markup of a gateway's HTML error page would hide the status.
		if (res.headers.get("Content-Type")?.includes("text/html")) reason = "";
	}
	reason = reason.slice(0, 500) || res.statusText || "no details given";
	return `${action} failed (HTTP ${res.status}): ${reason}`;
}

const errorMessage = (e: unknown) =>
	e instanceof Error ? e.message : String(e);

export default function Dashboard() {
	const [configInput, setConfigInput] = useState("");
	const [configError, setConfigError] = useState("");
	const configEdited = useRef(false);
	const [workflows, setWorkflows] = useState<WorkflowSummary[]>([]);
	const [chatInput, setChatInput] = useState("");
	const [chatLog, setChatLog] = useState("");
	const [streamingMessage, setStreamingMessage] = useState("");
	const [isSending, setIsSending] = useState(false);
	// State updates too late to stop a second send in the same tick.
	const sending = useRef(false);
	const [prUrl, setPrUrl] = useState("");

	useEffect(() => {
		const fetchConfig = async () => {
			try {
				const res = await fetch("/api/config");
				if (!res.ok) {
					throw new Error(await describeHttpError("Configuration load", res));
				}
				const data = await res.json();
				setConfigError("");
				if (!configEdited.current) {
					setConfigInput(JSON.stringify(data, null, 2));
				}
			} catch (e) {
				console.error("Failed to fetch config", e);
				setConfigError(errorMessage(e));
			}
		};
		fetchConfig();
		setWorkflows([{ id: "wf_12345", state: "running" }]);
	}, []);

	const updateConfig = async () => {
		try {
			// JSON is valid YAML; send raw string to backend for parsing
			const res = await fetch("/api/config", {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					"X-Requested-With": "XMLHttpRequest", // Required for CSRF mitigation
				},
				body: JSON.stringify({ config_yaml: configInput }),
			});
			if (res.ok) {
				const data = await res.json();
				const candidateUrl = data.pr_url ?? data.url;
				if (
					typeof candidateUrl === "string" &&
					(candidateUrl.startsWith("https://") ||
						candidateUrl.startsWith("http://"))
				) {
					setPrUrl(candidateUrl);
				}
			} else {
				alert(`Failed to submit PR: ${await res.text()}`);
			}
		} catch (e) {
			console.error("Failed to update config", e);
		}
	};

	const sendChat = async () => {
		if (!chatInput || sending.current) return;
		sending.current = true;
		setIsSending(true);
		setChatLog((prev) => `${prev}\nUser: ${chatInput}\nAssistant: `);
		setStreamingMessage("");

		const payload = {
			messages: [{ role: "user", content: chatInput }],
			stream: true,
		};
		setChatInput("");
		let localStreamingMessage = "";

		try {
			const res = await fetch("/v1/chat/completions", {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					"X-Requested-With": "XMLHttpRequest",
				},
				body: JSON.stringify(payload),
			});
			if (!res.ok)
				throw new Error(await describeHttpError("Chat request", res));

			const reader = res.body?.getReader();
			if (!reader) throw new Error("Response body is not readable");
			const decoder = new TextDecoder();
			let buffer = "";
			let finished = false;
			let streamError = "";

			while (!finished && !streamError) {
				const { done, value } = await reader.read();
				// The last line may lack its newline.
				buffer += done ? "\n" : decoder.decode(value, { stream: true });

				const lines = buffer.split("\n");
				buffer = lines.pop() || ""; // Keep the incomplete line in the buffer

				for (const line of lines) {
					// The space after "data:" is optional in an event stream.
					if (/^data: ?\[DONE\]\s*$/.test(line)) {
						finished = true;
						break;
					}
					if (line.startsWith("data:")) {
						try {
							const data = JSON.parse(line.slice(5));
							if (data.choices?.[0]?.delta?.content) {
								localStreamingMessage += data.choices[0].delta.content;
								setStreamingMessage(localStreamingMessage);
							}
							if (data.error) {
								const detail = data.error.message || data.error;
								streamError = detailText(detail).slice(0, 500);
								break;
							}
						} catch {
							// Ignore parse errors from partial JSON if any
						}
					}
				}
				if (done) break;
			}
			// The server may keep the connection open after [DONE] or an error.
			reader.cancel().catch(() => {});
			if (streamError) throw new Error(`Chat reply failed: ${streamError}`);
			if (!finished) {
				throw new Error("The chat reply ended before it was complete");
			}
			setChatLog((prev) => `${prev}${localStreamingMessage}\n`);
		} catch (e) {
			const partial = localStreamingMessage && `${localStreamingMessage}\n`;
			setChatLog((prev) => `${prev}${partial}[Error: ${errorMessage(e)}]\n`);
			// Give the prompt back, unless the user has started another one.
			setChatInput((current) => current || chatInput);
		} finally {
			setStreamingMessage("");
			sending.current = false;
			setIsSending(false);
		}
	};

	return (
		<div
			style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "2rem" }}
		>
			<div>
				<section
					style={{
						backgroundColor: "white",
						padding: "1.5rem",
						borderRadius: "8px",
						boxShadow: "0 1px 3px rgba(0,0,0,0.1)",
						marginBottom: "2rem",
					}}
				>
					<h2>Workflows</h2>
					<ul style={{ listStyleType: "none", padding: 0 }}>
						{workflows.map((wf) => (
							<li
								key={wf.id}
								style={{
									padding: "0.5rem 0",
									borderBottom: "1px solid #e5e7eb",
								}}
							>
								<strong>{wf.id}</strong> - Status:{" "}
								<span
									style={{ color: wf.state === "running" ? "green" : "gray" }}
								>
									{wf.state}
								</span>
							</li>
						))}
					</ul>
				</section>

				<section
					style={{
						backgroundColor: "white",
						padding: "1.5rem",
						borderRadius: "8px",
						boxShadow: "0 1px 3px rgba(0,0,0,0.1)",
					}}
				>
					{configError && (
						<p role="alert" style={{ color: "#b91c1c" }}>
							{configError}
						</p>
					)}
					<textarea
						style={{
							width: "100%",
							height: "300px",
							backgroundColor: "#f3f4f6",
							padding: "1rem",
							borderRadius: "4px",
							border: "1px solid #ccc",
							fontFamily: "monospace",
						}}
						value={configInput}
						onChange={(e) => {
							configEdited.current = true;
							setConfigInput(e.target.value);
						}}
					/>
					<button
						type="button"
						onClick={updateConfig}
						style={{
							marginTop: "1rem",
							padding: "0.5rem 1rem",
							backgroundColor: "#3b82f6",
							color: "white",
							border: "none",
							borderRadius: "4px",
							cursor: "pointer",
						}}
					>
						Submit Config PR
					</button>
					{prUrl && (
						<p style={{ marginTop: "1rem", color: "green" }}>
							PR Created:{" "}
							<a href={prUrl} target="_blank" rel="noopener noreferrer">
								{prUrl}
							</a>
						</p>
					)}
				</section>
			</div>

			<div>
				<section
					style={{
						backgroundColor: "white",
						padding: "1.5rem",
						borderRadius: "8px",
						boxShadow: "0 1px 3px rgba(0,0,0,0.1)",
						height: "100%",
						display: "flex",
						flexDirection: "column",
					}}
				>
					<h2>Interactive Chat</h2>
					<pre
						style={{
							flex: 1,
							backgroundColor: "#f3f4f6",
							padding: "1rem",
							borderRadius: "4px",
							whiteSpace: "pre-wrap",
							overflowY: "auto",
							minHeight: "300px",
						}}
					>
						{chatLog}
						{streamingMessage}
					</pre>
					<div style={{ display: "flex", gap: "0.5rem", marginTop: "1rem" }}>
						<input
							type="text"
							value={chatInput}
							onChange={(e) => setChatInput(e.target.value)}
							onKeyDown={(e) => e.key === "Enter" && sendChat()}
							placeholder="Type a message..."
							style={{
								flex: 1,
								padding: "0.5rem",
								border: "1px solid #d1d5db",
								borderRadius: "4px",
							}}
						/>
						<button
							type="button"
							onClick={sendChat}
							disabled={isSending}
							style={{
								padding: "0.5rem 1rem",
								backgroundColor: "#10b981",
								color: "white",
								border: "none",
								borderRadius: "4px",
								cursor: isSending ? "not-allowed" : "pointer",
								opacity: isSending ? 0.5 : 1,
							}}
						>
							Send
						</button>
					</div>
				</section>
			</div>
		</div>
	);
}
