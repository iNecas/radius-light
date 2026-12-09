// The relay: pairing clients with agents' channel sockets, isolation between machines and host generations, refusals,
// host replacement and loss, cancellation, limits and backpressure.

import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, before, describe, it } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { WebSocket } from "ws";
import {
	closeOf,
	connectHost,
	type Host,
	nextMessage,
	openChannel,
	openClient,
	pair,
	register,
	request,
	type Running,
	start,
} from "./harness.ts";

let service: Running;
before(async () => {
	service = await start();
});
after(async () => {
	await service.stop();
});

describe("pairing", () => {
	it("announces the owner and relays messages and closes unchanged", async () => {
		const machine = await register(service);
		const host = await connectHost(service, machine, { name: "renamed" });
		const listing = await request(service, "GET", "/v1/pi/servers?kind=env");
		const listed = listing.body.servers.find((server: { serverId: string }) => server.serverId === machine.serverId);
		assert.deepEqual([listed.status, listed.name], ["online", "renamed"]);
		const clientOpening = openClient(service, machine.serverId);
		const announced = await host.next("connection_open");
		assert.deepEqual(
			{ ...announced, connection_id: undefined },
			{ version: 2, type: "connection_open", connection_id: undefined, kind: "ws", principal: { kind: "user", id: "radius-light-owner", organization_id: "radius-light" } },
		);
		const channel = (await openChannel(service, machine, announced.connection_id)).socket!;
		const client = (await clientOpening).socket!;
		client.send(JSON.stringify({ type: "pi-env", token: "ab" }));
		assert.deepEqual(await nextMessage(channel), { data: Buffer.from('{"type":"pi-env","token":"ab"}'), binary: false });
		channel.send(Buffer.from([0, 1, 2]));
		assert.deepEqual(await nextMessage(client), { data: Buffer.from([0, 1, 2]), binary: true });
		channel.close(4001, "done");
		assert.deepEqual(await closeOf(client), { code: 4001, reason: "done" });
		host.socket.close();
	});

	it("refuses unknown, offline and unauthenticated clients", async () => {
		const machine = await register(service);
		assert.equal((await openClient(service, randomUUID())).status, 404);
		assert.equal((await openClient(service, machine.serverId)).status, 503);
		assert.equal((await openClient(service, machine.serverId, "wrong")).status, 401);
	});

	it("binds channels to their machine, session and host generation", async () => {
		const machine = await register(service);
		const other = await register(service);
		const host = await connectHost(service, machine);
		const otherHost = await connectHost(service, other);
		assert.equal((await openChannel(service, machine, randomUUID())).status, 404);
		const clientOpening = openClient(service, machine.serverId);
		const { connection_id: id } = await host.next("connection_open");
		assert.equal((await openChannel(service, other, id, other.access)).status, 404);
		assert.equal((await openChannel(service, machine, id, other.access)).status, 403);
		const paired = await openChannel(service, machine, id);
		assert.ok(paired.socket !== undefined && (await clientOpening).socket !== undefined);
		assert.equal((await openChannel(service, machine, id)).status, 404);
		// A replaced host's pending session fails, and its late channel cannot attach to the new host.
		const staleOpening = openClient(service, machine.serverId);
		const { connection_id: stale } = await host.next("connection_open");
		const replacement = await connectHost(service, machine, { replace: true });
		assert.equal((await staleOpening).status, 503);
		assert.equal((await openChannel(service, machine, stale)).status, 404);
		assert.equal(otherHost.socket.readyState, otherHost.socket.OPEN);
		for (const socket of [replacement.socket, otherHost.socket]) socket.close();
	});

	it("answers agent refusals, timeouts and host loss", async () => {
		const machine = await register(service);
		let host = await connectHost(service, machine);
		for (const [code, status] of [[1008, 403], [1011, 502]]) {
			const opening = openClient(service, machine.serverId);
			const { connection_id } = await host.next("connection_open");
			host.socket.send(JSON.stringify({ version: 2, type: "connection_close", connection_id, code }));
			assert.equal((await opening).status, status);
		}
		const timedOut = openClient(service, machine.serverId);
		const { connection_id: late } = await host.next("connection_open");
		assert.equal((await timedOut).status, 504);
		assert.equal((await host.next("connection_close")).connection_id, late);
		assert.equal((await openChannel(service, machine, late)).status, 404);
		const lost = openClient(service, machine.serverId);
		await host.next("connection_open");
		host.socket.terminate();
		assert.equal((await lost).status, 503);
		host = await connectHost(service, machine);
		const { client, channel } = await pair(service, machine, host);
		const closes = Promise.all([closeOf(client), closeOf(channel)]);
		host.socket.terminate();
		assert.deepEqual((await closes).map((close) => close.code), [1001, 1001]);
	});

	it("releases a session whose client went away while pairing", async () => {
		const machine = await register(service);
		const host = await connectHost(service, machine);
		const url = `${service.gateway.replace("http:", "ws:")}/v1/servers/${machine.serverId}/connect`;
		const client = new WebSocket(url, "pi-server.client.v2", { headers: { authorization: `Bearer ${service.secret}` } });
		client.on("error", () => {});
		const { connection_id } = await host.next("connection_open");
		client.terminate();
		assert.equal((await host.next("connection_close")).connection_id, connection_id);
		assert.equal((await openChannel(service, machine, connection_id)).status, 404);
		host.socket.close();
	});
});

describe("host protocol", () => {
	it("enforces one host per machine unless replacing", async () => {
		const machine = await register(service);
		const host = await connectHost(service, machine);
		await assert.rejects(connectHost(service, machine), { status: 409 });
		const replacement = await connectHost(service, machine, { replace: true });
		assert.deepEqual(await host.closed, { code: 1012, reason: "Server host replaced" });
		replacement.socket.send(JSON.stringify({ version: 2, type: "ping" }));
		assert.deepEqual(await replacement.next("pong"), { version: 2, type: "pong" });
		replacement.socket.send(JSON.stringify({ version: 2, type: "connection_close", connection_id: randomUUID(), code: 1000 }));
		replacement.socket.send(JSON.stringify({ version: 2, type: "ping" }));
		await replacement.next("pong");
		replacement.socket.close();
	});

	it("closes a host for malformed, binary or oversized messages", async () => {
		const cases: [(host: Host) => void, number][] = [
			[(host) => host.socket.send("{"), 1002],
			[(host) => host.socket.send(JSON.stringify({ version: 2, type: "credit" })), 1002],
			[(host) => host.socket.send(JSON.stringify({ version: 1, type: "ping" })), 1002],
			[(host) => host.socket.send(Buffer.from([2, 1])), 1002],
			[(host) => host.socket.send(JSON.stringify({ version: 2, type: "ping", pad: "x".repeat(17 * 1024) })), 1009],
		];
		for (const [misbehave, code] of cases) {
			const machine = await register(service);
			const host = await connectHost(service, machine);
			misbehave(host);
			assert.equal((await host.closed).code, code);
		}
	});
});

describe("limits", () => {
	it("refuses a machine's 33rd session", async () => {
		const machine = await register(service);
		const host = await connectHost(service, machine);
		const pending = Array.from({ length: 32 }, () => openClient(service, machine.serverId));
		for (let index = 0; index < 32; index++) await host.next("connection_open");
		assert.equal((await openClient(service, machine.serverId)).status, 503);
		host.socket.terminate();
		assert.deepEqual(new Set((await Promise.all(pending)).map((opened) => opened.status)), new Set([503]));
	});

	it("closes a session with 1009 for a message over 32 MiB", async () => {
		const machine = await register(service);
		const host = await connectHost(service, machine);
		const { client, channel } = await pair(service, machine, host);
		client.send(Buffer.alloc(32 * 1024 * 1024 + 1));
		assert.equal((await closeOf(channel)).code, 1009);
		host.socket.close();
	});

	it("stops reading a source while its destination does not take more", async () => {
		const machine = await register(service);
		const host = await connectHost(service, machine);
		const { client, channel } = await pair(service, machine, host);
		channel.pause();
		const chunk = Buffer.alloc(1024 * 1024);
		for (let index = 0; index < 96; index++) client.send(chunk);
		await sleep(1000);
		// Without backpressure the relay would have read everything into its own memory.
		assert.ok(client.bufferedAmount > 32 * 1024 * 1024, `buffered ${client.bufferedAmount}`);
		let received = 0;
		const all = new Promise<void>((resolve) =>
			channel.on("message", (data: Buffer) => {
				received += data.length;
				if (received === 96 * chunk.length) resolve();
			}),
		);
		channel.resume();
		await all;
		host.socket.close();
	});
});
