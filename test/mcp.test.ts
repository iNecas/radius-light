// p4's built-in Radius MCP connection succeeds, but offers no tools.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { register, request, start } from "./harness.ts";

describe("MCP stub", () => {
	it("initializes, acknowledges notifications and lists no tools without a session", async () => {
		const service = await start();
		try {
			const initialized = await request(service, "POST", "/mcp", {
				json: {
					jsonrpc: "2.0", id: 0, method: "initialize",
					params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "p4", version: "test" } },
				},
			});
			assert.equal(initialized.status, 200);
			assert.deepEqual(initialized.body, {
				jsonrpc: "2.0", id: 0,
				result: { protocolVersion: "2025-11-25", capabilities: { tools: {} }, serverInfo: { name: "radius-light", version: "0.1.0" } },
			});
			const notified = await request(service, "POST", "/mcp", { json: { jsonrpc: "2.0", method: "notifications/initialized" } });
			assert.equal(notified.status, 202);
			assert.equal(notified.body, undefined);
			for (const [id, method, result] of [["tools", "tools/list", { tools: [] }], [2, "ping", {}]] as const) {
				const answer = await request(service, "POST", "/mcp", { json: { jsonrpc: "2.0", id, method } });
				assert.equal(answer.status, 200);
				assert.deepEqual(answer.body, { jsonrpc: "2.0", id, result });
			}
			// Streamable HTTP clients may probe for an optional server-to-client stream.
			const stream = await fetch(`${service.gateway}/mcp`, { headers: { authorization: `Bearer ${service.secret}` } });
			assert.equal(stream.status, 405);
			assert.equal(stream.headers.get("allow"), "POST");
			await stream.arrayBuffer();
		} finally {
			await service.stop();
		}
	});

	it("requires the owner's shared secret, not agent credentials", async () => {
		const service = await start();
		try {
			const machine = await register(service);
			for (const auth of [null, "wrong", machine.access, machine.refresh]) {
				const answer = await request(service, "POST", "/mcp", { auth, json: { jsonrpc: "2.0", id: 1, method: "initialize" } });
				assert.equal(answer.status, 401);
			}
		} finally {
			await service.stop();
		}
	});

	it("rejects malformed requests and unknown methods with JSON-RPC errors", async () => {
		const service = await start();
		try {
			for (const [raw, status, id, code] of [
				["{", 400, null, -32700],
				["null", 400, null, -32600],
				['{"jsonrpc":"2.0","id":[],"method":"ping"}', 400, null, -32600],
				['{"jsonrpc":"2.0","id":3,"method":"tools/call"}', 200, 3, -32601],
			] as const) {
				const answer = await request(service, "POST", "/mcp", { raw });
				assert.equal(answer.status, status);
				assert.equal(answer.body.jsonrpc, "2.0");
				assert.equal(answer.body.id, id);
				assert.equal(answer.body.error.code, code);
			}
		} finally {
			await service.stop();
		}
	});
});
