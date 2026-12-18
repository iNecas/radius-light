// p4's device sign-in: starting, pending polls, the owner's approval page, single-use redemption, the fixed identity of
// `/v1/context`, refresh, refusals and client/grant separation, restarts and secret rotation, and attempt expiry.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { SignIns } from "../src/sign-ins.ts";
import { register, request, type Running, start } from "./harness.ts";

/** Starts a sign-in as p4 does. */
async function startSignIn(service: Running): Promise<{ device_code: string; user_code: string; verification_uri: string }> {
	const answer = await request(service, "POST", "/v1/oauth/device", {
		form: { client_id: "pi-gateway", scope: "gateway offline_access" },
		auth: null,
	});
	assert.equal(answer.status, 200);
	return answer.body;
}

/** Polls a sign-in as p4 does. */
function poll(service: Running, deviceCode: string, client = "pi-gateway") {
	const form = { grant_type: "urn:ietf:params:oauth:grant-type:device_code", client_id: client, device_code: deviceCode };
	return request(service, "POST", "/v1/oauth/token", { form, auth: null });
}

/** Refreshes as p4 does. */
function refreshAsP4(service: Running, refreshToken: string, client = "pi-gateway") {
	const form = { grant_type: "refresh_token", client_id: client, refresh_token: refreshToken };
	return request(service, "POST", "/v1/oauth/token", { form, auth: null });
}

/** Submits the approval page's form, as a browser on the page does unless `origin` says otherwise. */
async function approve(
	service: Running,
	fields: Record<string, string>,
	options: { origin?: string; query?: string } = {},
): Promise<{ status: number; html: string }> {
	const response = await fetch(`${service.gateway}/device${options.query ?? ""}`, {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded", origin: options.origin ?? service.gateway },
		body: new URLSearchParams(fields).toString(),
	});
	return { status: response.status, html: await response.text() };
}

describe("device sign-in", () => {
	it("signs p4 in with the shared secret once the owner approves, once", async () => {
		const service = await start();
		try {
			const started = await startSignIn(service);
			assert.equal(started.verification_uri, `${service.gateway}/device`);
			assert.match(started.user_code, /^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$/);
			assert.equal((await poll(service, started.device_code)).body.error, "authorization_pending");
			const form = await fetch(started.verification_uri);
			assert.equal(form.status, 200);
			assert.match(form.headers.get("content-security-policy") ?? "", /default-src 'none'/);
			// The device approval stays on its own page: its form may submit nowhere else.
			assert.match(form.headers.get("content-security-policy") ?? "", /form-action 'self';/);
			// Browsers send `Origin: null` on form POSTs under `no-referrer`, even to this same origin.
			assert.equal(form.headers.get("referrer-policy"), "same-origin");
			assert.match(await form.text(), /<form method="post" action="\/device">/);
			const approved = await approve(service, { user_code: started.user_code.toLowerCase(), secret: service.secret });
			assert.equal(approved.status, 200);
			assert.ok(!approved.html.includes(service.secret));
			const granted = await poll(service, started.device_code);
			assert.equal(granted.status, 200);
			assert.deepEqual(granted.body, {
				access_token: service.secret,
				refresh_token: service.secret,
				token_type: "Bearer",
				expires_in: 86_400,
			});
			assert.equal((await poll(service, started.device_code)).body.error, "invalid_grant");
			const context = await request(service, "GET", "/v1/context", { auth: granted.body.access_token });
			assert.equal(context.status, 200);
			assert.equal(context.body.actor.principal_id, "radius-light-owner");
			assert.equal(context.body.organization.id, "radius-light");
			assert.equal(context.body.organization.name, "radius-light");
			const refreshed = await refreshAsP4(service, granted.body.refresh_token);
			assert.deepEqual(refreshed.body, granted.body);
			assert.ok(!service.stderr().includes(service.secret));
		} finally {
			await service.stop();
		}
	});

	it("refuses wrong secrets, unknown codes, other origins and secrets in the URL, without reflecting them", async () => {
		const service = await start();
		try {
			const started = await startSignIn(service);
			const wrong = `wrong-${service.secret}`;
			const refusals = [
				await approve(service, { user_code: started.user_code, secret: wrong }),
				await approve(service, { user_code: "ZZZZ-ZZZZ", secret: service.secret }),
				await approve(service, { user_code: started.user_code }),
				await approve(service, {}, { query: `?${new URLSearchParams({ user_code: started.user_code, secret: service.secret })}` }),
				await approve(service, { user_code: started.user_code, secret: service.secret }, { origin: "http://evil.example" }),
				await approve(service, { user_code: started.user_code, secret: service.secret }, { origin: "null" }),
			];
			assert.deepEqual(refusals.map((refusal) => refusal.status), [400, 400, 400, 400, 403, 403]);
			for (const { html } of refusals) {
				assert.ok(!html.includes(service.secret) && !html.includes(started.user_code));
			}
			assert.equal((await poll(service, started.device_code)).body.error, "authorization_pending");
			assert.equal((await poll(service, "rld_unknown")).body.error, "invalid_grant");
			const oversized = await approve(service, { user_code: started.user_code, secret: "x".repeat(20_000) });
			assert.equal(oversized.status, 413);
			const oversizedStart = await request(service, "POST", "/v1/oauth/device", { form: { client_id: "pi-gateway", pad: "x".repeat(20_000) }, auth: null });
			assert.equal(oversizedStart.status, 413);
		} finally {
			await service.stop();
		}
	});

	it("keeps p4's grants apart from the agents'", async () => {
		const service = await start();
		try {
			const machine = await register(service);
			const startAs = (form: Record<string, string>) => request(service, "POST", "/v1/oauth/device", { form, auth: null });
			assert.equal((await startAs({ client_id: "pi-env" })).body.error, "invalid_client");
			assert.equal((await startAs({ client_id: "pi-gateway", scope: "host" })).body.error, "invalid_scope");
			const started = await startSignIn(service);
			await approve(service, { user_code: started.user_code, secret: service.secret });
			assert.equal((await poll(service, started.device_code, "pi-env")).body.error, "unsupported_grant_type");
			assert.equal((await poll(service, started.device_code, "other")).body.error, "invalid_client");
			const code = { grant_type: "urn:radius:params:oauth:grant-type:enrollment_code", client_id: "pi-gateway", code: "X", server_id: machine.serverId };
			assert.equal((await request(service, "POST", "/v1/oauth/token", { form: code, auth: null })).body.error, "unsupported_grant_type");
			assert.equal((await refreshAsP4(service, service.secret, "pi-env")).body.error, "invalid_grant");
			assert.equal((await refreshAsP4(service, machine.refresh)).body.error, "invalid_grant");
			assert.equal((await refreshAsP4(service, "")).body.error, "invalid_request");
			for (const token of [machine.access, machine.refresh, null]) {
				assert.equal((await request(service, "GET", "/v1/context", { auth: token })).status, 401);
			}
			// The approved attempt is still redeemable: the refusals above did not touch it.
			assert.equal((await poll(service, started.device_code)).status, 200);
		} finally {
			await service.stop();
		}
	});

	it("forgets pending sign-ins on restart, keeps completed ones, and ends them when the secret changes", async () => {
		const first = await start();
		const machine = await register(first);
		const pending = await startSignIn(first);
		await first.stop();
		const port = Number(new URL(first.gateway).port);
		const second = await start({ stateDir: first.stateDir, secret: first.secret, port });
		try {
			assert.equal((await poll(second, pending.device_code)).body.error, "invalid_grant");
			assert.equal((await approve(second, { user_code: pending.user_code, secret: second.secret })).status, 400);
			assert.equal((await refreshAsP4(second, first.secret)).status, 200);
			assert.equal((await request(second, "GET", "/v1/context", { auth: first.secret })).status, 200);
		} finally {
			await second.stop();
		}
		const rotated = await start({ stateDir: first.stateDir, port });
		try {
			assert.equal((await refreshAsP4(rotated, first.secret)).body.error, "invalid_grant");
			assert.equal((await request(rotated, "GET", "/v1/context", { auth: first.secret })).status, 401);
			const form = { grant_type: "refresh_token", client_id: "pi-env", refresh_token: machine.refresh };
			assert.equal((await request(rotated, "POST", "/v1/oauth/token", { form, auth: null })).status, 200);
			const again = await startSignIn(rotated);
			await approve(rotated, { user_code: again.user_code, secret: rotated.secret });
			assert.equal((await poll(rotated, again.device_code)).body.access_token, rotated.secret);
		} finally {
			await rotated.stop();
		}
	});
});

describe("sign-in attempts", () => {
	it("expire after 10 minutes, approved or not", (context) => {
		context.mock.timers.enable({ apis: ["Date"], now: 0 });
		const signIns = new SignIns();
		const pending = signIns.start();
		const approved = signIns.start();
		assert.ok(signIns.approve(approved.userCode.replace("-", " ")));
		context.mock.timers.tick(10 * 60_000);
		assert.equal(signIns.redeem(pending.deviceCode), "expired");
		assert.equal(signIns.approve(approved.userCode), false);
		assert.equal(signIns.redeem(approved.deviceCode), "unknown");
		const late = signIns.start();
		context.mock.timers.tick(10 * 60_000 - 1);
		assert.ok(signIns.approve(late.userCode));
		assert.equal(signIns.redeem(late.deviceCode), "approved");
		assert.equal(signIns.redeem(late.deviceCode), "unknown");
	});
});
