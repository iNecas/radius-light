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
	openChannelWithTicket,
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
	it("speaks host v6, picking the newest offered", async () => {
		for (const offered of [
			["pi-server.host.v6"],
			["pi-server.host.v5", "pi-server.host.v6"],
			["pi-server.host.v6", "pi-server.host.v5"],
		]) {
			const machine = await register(service);
			const host = await connectHost(service, machine, { protocol: offered });
			assert.equal(host.socket.protocol, "pi-server.host.v6");
			host.socket.close();
		}
		const machine = await register(service);
		const v5 = await connectHost(service, machine);
		assert.equal(v5.socket.protocol, "pi-server.host.v5");
		v5.socket.close();
		await assert.rejects(connectHost(service, machine, { protocol: "pi-server.host.v4" }), { status: 400 });
	});

	it("pairs a ticketed host's channels by single-use ticket, and keeps the bearer path open", async () => {
		const machine = await register(service);
		const host = await connectHost(service, machine, { protocol: "pi-server.host.v6", tickets: true });
		const clientOpening = openClient(service, machine.serverId);
		const announced = await host.next("connection_open");
		assert.ok(typeof announced.channel_ticket === "string");
		const { connection_id: id, channel_ticket: ticket } = announced;
		// A ticket the relay did not issue is refused; the agent may retry with its bearer.
		assert.equal((await openChannelWithTicket(service, machine.serverId, id, `wrong-${ticket}`)).status, 401);
		const channel = (await openChannelWithTicket(service, machine.serverId, id, ticket)).socket!;
		const client = (await clientOpening).socket!;
		client.send("over v6");
		assert.deepEqual(await nextMessage(channel), { data: Buffer.from("over v6"), binary: false });
		// The ticket is spent with the pairing: a second use is refused.
		assert.equal((await openChannelWithTicket(service, machine.serverId, id, ticket)).status, 401);
		const bearerOpening = openClient(service, machine.serverId);
		const second = await host.next("connection_open");
		assert.ok(typeof second.channel_ticket === "string");
		// A host that asked for tickets may still pair by bearer, as one retrying a refused ticketed upgrade does.
		const byBearer = (await openChannel(service, machine, second.connection_id)).socket!;
		assert.ok((await bearerOpening).socket !== undefined);
		byBearer.close();
		client.close();
		host.socket.close();
	});

	it("pairs a v6 host's channels by bearer when it did not ask for tickets", async () => {
		const machine = await register(service);
		const host = await connectHost(service, machine, { protocol: "pi-server.host.v6" });
		const clientOpening = openClient(service, machine.serverId);
		const announced = await host.next("connection_open");
		assert.equal(announced.channel_ticket, undefined);
		const channel = (await openChannel(service, machine, announced.connection_id)).socket!;
		assert.ok((await clientOpening).socket !== undefined);
		channel.close();
		host.socket.close();
	});

	it("releases a spent ticket with its session", async () => {
		const machine = await register(service);
		const host = await connectHost(service, machine, { protocol: "pi-server.host.v6", tickets: true });
		// A client's upgrade waits for its agent channel; its socket is terminated before it opens.
		const url = `${service.gateway.replace("http:", "ws:")}/v1/servers/${machine.serverId}/connect`;
		const client = new WebSocket(url, "pi-server.client.v2", { headers: { authorization: `Bearer ${service.secret}` } });
		client.on("error", () => {});
		const { connection_id: id, channel_ticket: ticket } = await host.next("connection_open");
		client.terminate();
		assert.equal((await host.next("connection_close")).connection_id, id);
		assert.equal((await openChannelWithTicket(service, machine.serverId, id, ticket)).status, 401);
		host.socket.close();
	});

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
