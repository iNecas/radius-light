// Startup, binding and state ownership: required configuration, loopback-only listeners, corrupt or unsupported
// state, one owner per state directory, recovery after a crash, and storage failure.

import assert from "node:assert/strict";
import { mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { connectHost, enrollmentCode, freePort, register, request, run, scratchDir, start } from "./harness.ts";

describe("configuration", () => {
	it("requires all three variables and a loopback gateway", async () => {
		const stateDir = join(scratchDir(), "state");
		const valid = { RADIUS_LIGHT_GATEWAY: `http://127.0.0.1:${await freePort()}`, RADIUS_LIGHT_SECRET: "s", RADIUS_LIGHT_STATE_DIR: stateDir };
		for (const missing of ["RADIUS_LIGHT_GATEWAY", "RADIUS_LIGHT_SECRET", "RADIUS_LIGHT_STATE_DIR"] as const) {
			const exit = await run({ ...valid, [missing]: undefined });
			assert.equal(exit.code, 1);
			assert.match(exit.stderr, new RegExp(missing));
		}
		const remote = await run({ ...valid, RADIUS_LIGHT_GATEWAY: "http://0.0.0.0:8787" });
		assert.equal(remote.code, 1);
		assert.match(remote.stderr, /RADIUS_LIGHT_GATEWAY/);
	});

	it("listens on both loopback addresses for localhost, and nowhere else", async () => {
		const port = await freePort();
		const service = await start({ gateway: `http://localhost:${port}/`, port });
		try {
			for (const host of ["127.0.0.1", "[::1]"]) {
				const response = await fetch(`http://${host}:${port}/v1/pi/servers`, { headers: { authorization: `Bearer ${service.secret}` } });
				assert.equal(response.status, 200, host);
			}
			const enrollment = await request(service, "POST", "/v1/pi/servers/enrollments", { json: {} });
			assert.match(enrollment.body.install.sh, new RegExp(`--gateway 'http://localhost:${port}'`));
		} finally {
			await service.stop();
		}
		const literal = await start();
		try {
			const port2 = new URL(literal.gateway).port;
			await assert.rejects(fetch(`http://[::1]:${port2}/v1/pi/servers`));
		} finally {
			await literal.stop();
		}
	});
});

describe("state directory", () => {
	it("creates private state, and refuses corrupt or unsupported state without touching it", async () => {
		const service = await start();
		await service.stop();
		assert.equal(statSync(service.stateDir).mode & 0o777, 0o700);
		assert.equal(statSync(join(service.stateDir, "state.json")).mode & 0o777, 0o600);
		const file = join(service.stateDir, "state.json");
		for (const content of ["{not json", JSON.stringify({ version: 2, machines: {}, codes: [], removed: [] }), JSON.stringify({ version: 1, machines: [] })]) {
			writeFileSync(file, content);
			await assert.rejects(start({ stateDir: service.stateDir }), /state\.json/);
			assert.equal(readFileSync(file, "utf8"), content);
		}
	});

	it("has one owner at a time, also after the owner crashed", async () => {
		const first = await start();
		const machine = await register(first, "kept");
		await assert.rejects(start({ stateDir: first.stateDir }), /used by another radius-light process/);
		const crash = await first.stop("SIGKILL");
		assert.equal(crash.signal, "SIGKILL");
		const second = await start({ stateDir: first.stateDir });
		try {
			const listing = await request(second, "GET", "/v1/pi/servers?kind=env");
			assert.deepEqual(listing.body.servers.map((server: { name: string }) => server.name), ["kept"]);
			(await connectHost(second, machine)).socket.close();
		} finally {
			await second.stop();
		}
	});

	it("stops and disconnects everyone when the snapshot cannot be written", async () => {
		const service = await start();
		const machine = await register(service);
		const host = await connectHost(service, machine);
		// A directory where the temporary snapshot goes makes the next write fail.
		mkdirSync(join(service.stateDir, "state.json.tmp"));
		const before = readFileSync(join(service.stateDir, "state.json"), "utf8");
		await assert.rejects(enrollmentCode(service));
		const exit = await service.exited;
		assert.equal(exit.code, 1);
		await host.closed;
		assert.equal(readFileSync(join(service.stateDir, "state.json"), "utf8"), before);
		assert.doesNotMatch(exit.stderr, new RegExp(service.secret));
	});
});
