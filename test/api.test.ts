// The management and token API: enrollment codes, redemption, refresh, removal, persistence across restarts, secret
// rotation and credential privilege separation.

import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import {
	connectHost,
	enrollmentCode,
	openClient,
	redeem,
	refresh,
	register,
	request,
	type Running,
	start,
} from "./harness.ts";

/** Rewrites the stopped service's snapshot with `change`. */
function editState(service: Running, change: (state: any) => void): void {
	const file = join(service.stateDir, "state.json");
	const state = JSON.parse(readFileSync(file, "utf8"));
	change(state);
	writeFileSync(file, JSON.stringify(state));
}

describe("enrollment", () => {
	it("issues codes with install commands and registers the redeeming machine", async () => {
		const service = await start();
		try {
			const enrollment = await request(service, "POST", "/v1/pi/servers/enrollments", { json: { name: "hint" } });
			assert.equal(enrollment.status, 201);
			const { code, expires_at, install } = enrollment.body;
			assert.ok(Date.parse(expires_at) - Date.now() > 9 * 60_000);
			assert.equal(install.sh, `pi-env install --gateway '${service.gateway}' --code '${code}' --name 'hint'`);
			assert.equal(install.ps1, `pi-env install --gateway '${service.gateway}' --code '${code}' --name 'hint'`);
			const serverId = randomUUID();
			const answer = await redeem(service, code, serverId);
			assert.equal(answer.status, 200);
			assert.equal(answer.body.server_id, serverId);
			assert.equal(answer.body.organization_id, "radius-light");
			assert.equal(answer.body.principal_id, "radius-light-owner");
			assert.equal(answer.body.expires_in, 86_400);
			assert.equal(answer.body.public_origin, undefined);
			const listing = await request(service, "GET", "/v1/pi/servers?kind=env");
			assert.deepEqual(
				listing.body.servers.map(({ lastSeenAt, ...server }: { lastSeenAt: string }) => server),
				[{ serverId, kind: "env", name: "hint", organization: { id: "radius-light", name: "radius-light" }, status: "offline" }],
			);
		} finally {
			await service.stop();
		}
	});

	it("lets one of concurrent redemptions win, and rejected input keeps the code", async () => {
		const service = await start();
		try {
			const code = await enrollmentCode(service);
			const known = await register(service);
			for (const [serverId, name] of [
				["not-a-uuid", undefined],
				[randomUUID().toUpperCase(), undefined],
				[randomUUID(), "x".repeat(101)],
				[known.serverId, undefined],
			] as const) {
				const answer = await redeem(service, code, serverId, name);
				assert.equal(answer.status, 400);
				assert.notEqual(answer.body.error, "invalid_grant");
			}
			assert.equal((await redeem(service, code, known.serverId)).body.error, "server_id_claimed");
			const answers = await Promise.all([randomUUID(), randomUUID(), randomUUID()].map((id) => redeem(service, code, id)));
			assert.deepEqual(answers.map((answer) => answer.status).sort(), [200, 400, 400]);
			assert.ok(answers.filter((answer) => answer.status === 400).every((answer) => answer.body.error === "invalid_grant"));
			const oversized = await request(service, "POST", "/v1/pi/servers/enrollments", { raw: JSON.stringify({ name: "x".repeat(20_000) }) });
			assert.equal(oversized.status, 413);
		} finally {
			await service.stop();
		}
	});

	it("keeps codes across restarts until they expire", async () => {
		const first = await start();
		const live = await enrollmentCode(first);
		const expired = await enrollmentCode(first);
		await first.stop();
		const hashes = JSON.parse(readFileSync(join(first.stateDir, "state.json"), "utf8")).codes;
		assert.ok(!JSON.stringify(hashes).includes(live));
		editState(first, (state) => (state.codes[1].expiresAt = Date.now() - 1));
		const second = await start({ stateDir: first.stateDir });
		try {
			assert.equal((await redeem(second, expired, randomUUID())).body.error, "invalid_grant");
			assert.equal((await redeem(second, live, randomUUID())).status, 200);
		} finally {
			await second.stop();
		}
	});
});

describe("credentials", () => {
	it("refreshes with a stable refresh token and keeps credentials across restarts and secret rotation", async () => {
		const first = await start();
		const machine = await register(first);
		const refreshed = await refresh(first, machine.refresh);
		assert.equal(refreshed.status, 200);
		assert.equal(refreshed.body.refresh_token, undefined);
		assert.notEqual(refreshed.body.access_token, machine.access);
		const code = await enrollmentCode(first);
		await first.stop();
		const rotated = await start({ stateDir: first.stateDir, port: Number(new URL(first.gateway).port) });
		try {
			assert.equal((await request(rotated, "GET", "/v1/pi/servers", { auth: first.secret })).status, 401);
			assert.equal((await openClient(rotated, machine.serverId, first.secret)).status, 401);
			assert.equal((await refresh(rotated, machine.refresh)).status, 200);
			for (const token of [machine.access, refreshed.body.access_token]) (await connectHost(rotated, { ...machine, access: token }, { replace: true })).socket.close();
			assert.equal((await redeem(rotated, code, randomUUID())).status, 200);
		} finally {
			await rotated.stop();
		}
	});

	it("refuses expired access tokens on new connections", async () => {
		const first = await start();
		const machine = await register(first);
		await first.stop();
		editState(first, (state) => (state.machines[machine.serverId].access[0].expiresAt = Date.now() - 1));
		const second = await start({ stateDir: first.stateDir });
		try {
			await assert.rejects(connectHost(second, machine), { status: 401 });
			const access = (await refresh(second, machine.refresh)).body.access_token;
			(await connectHost(second, { ...machine, access })).socket.close();
		} finally {
			await second.stop();
		}
	});

	it("keeps each credential to its own purpose", async () => {
		const service = await start();
		try {
			const machine = await register(service);
			const other = await register(service);
			for (const token of [machine.access, machine.refresh, null]) {
				assert.equal((await request(service, "GET", "/v1/pi/servers", { auth: token })).status, 401);
				assert.equal((await request(service, "POST", "/v1/pi/servers/enrollments", { auth: token, json: {} })).status, 401);
				assert.equal((await openClient(service, machine.serverId, token)).status, 401);
			}
			await assert.rejects(connectHost(service, machine, { token: service.secret }), { status: 401 });
			await assert.rejects(connectHost(service, machine, { token: machine.refresh }), { status: 401 });
			await assert.rejects(connectHost(service, other, { token: machine.access }), { status: 403 });
			assert.equal((await refresh(service, machine.access)).body.error, "invalid_grant");
		} finally {
			await service.stop();
		}
	});
});

describe("removal", () => {
	it("revokes the machine, disconnects it and keeps its ID from reuse across restarts", async () => {
		const first = await start();
		const machine = await register(first);
		const kept = await register(first);
		const host = await connectHost(first, machine);
		const keptHost = await connectHost(first, kept);
		const path = `/v1/pi/servers/radius-light/${machine.serverId}`;
		assert.equal((await request(first, "DELETE", `/v1/pi/servers/other/${kept.serverId}`)).status, 404);
		assert.equal((await request(first, "DELETE", path)).status, 204);
		assert.equal((await host.closed).code, 1008);
		assert.equal((await request(first, "DELETE", path)).status, 404);
		assert.equal(keptHost.socket.readyState, keptHost.socket.OPEN);
		keptHost.socket.close();
		await first.stop();
		const second = await start({ stateDir: first.stateDir });
		try {
			assert.equal((await openClient(second, machine.serverId)).status, 404);
			await assert.rejects(connectHost(second, machine), { status: 401 });
			assert.equal((await refresh(second, machine.refresh)).body.error, "invalid_grant");
			assert.equal((await redeem(second, await enrollmentCode(second), machine.serverId)).body.error, "server_id_claimed");
			const listing = await request(second, "GET", "/v1/pi/servers?kind=env");
			assert.deepEqual(listing.body.servers.map((server: { serverId: string }) => server.serverId), [kept.serverId]);
		} finally {
			await second.stop();
		}
	});
});
