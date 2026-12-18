// p4's browser sign-in: the OAuth config discovery, the authorization page, the owner's approval (which sends the
// browser back with a single-use code bound to the sign-in's return address and PKCE verifier), the code exchange,
// refusals, and keeping the browser grants apart from the device flow's and the agents'.

import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { describe, it } from "node:test";
import { request, type Running, start } from "./harness.ts";

/** A PKCE pair, as p4's browser flow makes one. */
function pkce(): { verifier: string; challenge: string } {
	const verifier = randomBytes(32).toString("base64url");
	return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

/** The authorize URL p4's browser flow opens; `over` replaces parameters (`""` drops one). */
function ask(service: Running, redirect: string, over: Record<string, string> = {}): { verifier: string; url: URL } {
	const { verifier, challenge } = pkce();
	const params: Record<string, string> = {
		response_type: "code",
		client_id: "pi-gateway",
		redirect_uri: redirect,
		scope: "gateway offline_access",
		code_challenge: challenge,
		code_challenge_method: "S256",
		handoff: "url",
		state: randomUUID(),
		...over,
	};
	const query = new URLSearchParams(Object.entries(params).filter(([, value]) => value !== ""));
	return { verifier, url: new URL(`${service.gateway}/authorize?${query}`) };
}

/** Opens the approval page of `url`: its status, HTML and hidden request handle (absent when there is no form). */
async function openApproval(url: string): Promise<{ status: number; html: string; handle?: string; csp?: string }> {
	const response = await fetch(url);
	const html = await response.text();
	return {
		status: response.status,
		html,
		handle: /name="request" value="([^"]*)"/.exec(html)?.[1],
		csp: response.headers.get("content-security-policy") ?? undefined,
	};
}

/** Submits the approval page's form, as a browser on the page does unless `origin` says otherwise. */
async function approve(
	service: Running,
	handle: string,
	secret: string,
	options: { origin?: string } = {},
): Promise<{ status: number; html: string; location?: string }> {
	const response = await fetch(`${service.gateway}/authorize`, {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded", origin: options.origin ?? service.gateway },
		body: new URLSearchParams({ request: handle, secret }).toString(),
		redirect: "manual",
	});
	return { status: response.status, html: await response.text(), location: response.headers.get("location") ?? undefined };
}

/** Exchanges an authorization code as p4 does. */
function exchange(
	service: Running,
	fields: { code: string; redirect_uri: string; code_verifier: string; client_id?: string },
) {
	const form = {
		grant_type: "authorization_code",
		client_id: fields.client_id ?? "pi-gateway",
		code: fields.code,
		redirect_uri: fields.redirect_uri,
		code_verifier: fields.code_verifier,
	};
	return request(service, "POST", "/v1/oauth/token", { form, auth: null });
}

describe("browser sign-in", () => {
	it("discovers the authorization page and signs p4 in once the owner approves", async () => {
		const service = await start();
		try {
			const discovery = await request(service, "GET", "/v1/oauth", { auth: null });
			assert.deepEqual(discovery, { status: 200, body: { authorizationEndpoint: `${service.gateway}/authorize` } });
			const redirect = "http://127.0.0.1:1456/oauth/callback";
			const a = ask(service, redirect, { product: "pi-roam" });
			const page = await openApproval(a.url.toString());
			assert.equal(page.status, 200);
			// The page's form may also end on a loopback address: its approval sends the browser there, and a browser checks
			// a form submission's redirects against `form-action` (Chrome reports the block against the form's action).
			assert.equal(
				page.csp,
				"default-src 'none'; style-src 'unsafe-inline'; form-action 'self' http://localhost:* http://127.0.0.1:* https://localhost:* https://127.0.0.1:*; frame-ancestors 'none'; base-uri 'none'",
			);
			assert.match(page.html, /<form method="post" action="\/authorize">/);
			assert.ok(!page.html.includes(service.secret));
			const approved = await approve(service, page.handle!, service.secret);
			assert.equal(approved.status, 302);
			assert.ok(!approved.html.includes(service.secret));
			const back = new URL(approved.location!);
			assert.equal(`${back.origin}${back.pathname}`, redirect);
			assert.equal(back.searchParams.get("state"), a.url.searchParams.get("state"));
			const code = back.searchParams.get("code");
			assert.ok(code);
			const granted = await exchange(service, { code: code!, redirect_uri: redirect, code_verifier: a.verifier });
			assert.deepEqual(granted, {
				status: 200,
				body: { access_token: service.secret, refresh_token: service.secret, token_type: "Bearer", expires_in: 86_400 },
			});
			const context = await request(service, "GET", "/v1/context", { auth: service.secret });
			assert.equal(context.status, 200);
			assert.equal(context.body.actor.principal_id, "radius-light-owner");
			const again = await exchange(service, { code: code!, redirect_uri: redirect, code_verifier: a.verifier });
			assert.equal(again.body.error, "invalid_grant");
			assert.ok(!service.stderr().includes(service.secret));
		} finally {
			await service.stop();
		}
	});

	it("exchanges a code only for its own return address and verifier, and stays usable after a refusal", async () => {
		const service = await start();
		try {
			const redirect = "http://127.0.0.1:1456/oauth/callback";
			const a = ask(service, redirect);
			const { handle } = await openApproval(a.url.toString());
			const approved = await approve(service, handle!, service.secret);
			const code = new URL(approved.location!).searchParams.get("code")!;
			const wrongVerifier = await exchange(service, { code, redirect_uri: redirect, code_verifier: "wrong-verifier" });
			assert.equal(wrongVerifier.body.error, "invalid_grant");
			const wrongAddress = await exchange(service, {
				code,
				redirect_uri: "http://127.0.0.1:1457/oauth/callback",
				code_verifier: a.verifier,
			});
			assert.equal(wrongAddress.body.error, "invalid_grant");
			const missing = await request(service, "POST", "/v1/oauth/token", {
				form: { grant_type: "authorization_code", client_id: "pi-gateway", code, redirect_uri: redirect },
				auth: null,
			});
			assert.equal(missing.body.error, "invalid_request");
			const granted = await exchange(service, { code, redirect_uri: redirect, code_verifier: a.verifier });
			assert.equal(granted.status, 200);
			assert.equal((await exchange(service, { code, redirect_uri: redirect, code_verifier: a.verifier })).body.error, "invalid_grant");
		} finally {
			await service.stop();
		}
	});

	it("refuses wrong secrets (keeping the page), other origins and unknown requests, without reflecting them", async () => {
		const service = await start();
		try {
			const a = ask(service, "http://127.0.0.1:1456/oauth/callback");
			const { handle } = await openApproval(a.url.toString());
			const wrong = await approve(service, handle!, `wrong-${service.secret}`);
			assert.equal(wrong.status, 400);
			assert.match(wrong.html, /class="problem"/);
			assert.equal(/name="request" value="([^"]*)"/.exec(wrong.html)?.[1], handle);
			assert.ok(!wrong.html.includes(service.secret));
			for (const origin of ["http://evil.example", "null"]) {
				const refused = await approve(service, handle!, service.secret, { origin });
				assert.equal(refused.status, 403);
				assert.ok(!refused.html.includes("name=\"request\""));
			}
			const unknown = await approve(service, `rlq_${"x".repeat(43)}`, service.secret);
			assert.equal(unknown.status, 400);
			assert.ok(!unknown.html.includes("name=\"request\""));
			const approved = await approve(service, handle!, service.secret);
			assert.equal(approved.status, 302);
			const context = await request(service, "GET", "/v1/context", { auth: service.secret });
			assert.equal(context.status, 200);
		} finally {
			await service.stop();
		}
	});

	it("serves no approval page for a sign-in p4 did not start", async () => {
		const service = await start();
		try {
			const redirect = "http://127.0.0.1:1456/oauth/callback";
			const asks = [
				ask(service, redirect, { client_id: "pi-env" }).url,
				ask(service, redirect, { response_type: "token" }).url,
				ask(service, "http://evil.example/oauth/callback").url,
				ask(service, "file:///dev/null").url,
				ask(service, redirect, { code_challenge: "" }).url,
				ask(service, redirect, { code_challenge: "short" }).url,
				ask(service, redirect, { code_challenge_method: "plain" }).url,
				ask(service, redirect, { scope: "host offline_access" }).url,
			];
			for (const url of asks) {
				const page = await openApproval(url.toString());
				assert.equal(page.status, 400, url.search);
				assert.ok(!page.html.includes("name=\"request\""));
				assert.ok(!page.html.includes(service.secret));
			}
			assert.equal((await openApproval(`${service.gateway}/authorize`)).status, 400);
		} finally {
			await service.stop();
		}
	});

	it("keeps the browser grants apart from the device flow's and the agents'", async () => {
		const service = await start();
		try {
			const a = ask(service, "http://127.0.0.1:1456/oauth/callback");
			const { handle } = await openApproval(a.url.toString());
			const approved = await approve(service, handle!, service.secret);
			const code = new URL(approved.location!).searchParams.get("code")!;
			const asAgent = await exchange(service, {
				code,
				redirect_uri: "http://127.0.0.1:1456/oauth/callback",
				code_verifier: a.verifier,
				client_id: "pi-env",
			});
			assert.equal(asAgent.body.error, "unsupported_grant_type");
			// The code is untouched by the refusal above.
			const granted = await exchange(service, {
				code,
				redirect_uri: "http://127.0.0.1:1456/oauth/callback",
				code_verifier: a.verifier,
			});
			assert.equal(granted.status, 200);
			const started = await request(service, "POST", "/v1/oauth/device", {
				form: { client_id: "pi-gateway", scope: "gateway offline_access", product: "pi-roam" },
				auth: null,
			});
			assert.equal(started.status, 200);
		} finally {
			await service.stop();
		}
	});

	it("forgets pending browser sign-ins on restart, keeps completed ones", async () => {
		const first = await start();
		const a = ask(first, "http://127.0.0.1:1456/oauth/callback");
		const { handle } = await openApproval(a.url.toString());
		await first.stop();
		const port = Number(new URL(first.gateway).port);
		const second = await start({ stateDir: first.stateDir, secret: first.secret, port });
		try {
			// The old page's handle is gone; the owner starts the sign-in again in p4.
			assert.equal((await approve(second, handle!, second.secret)).status, 400);
			const b = ask(second, "http://127.0.0.1:1456/oauth/callback");
			const fresh = await openApproval(b.url.toString());
			const approved = await approve(second, fresh.handle!, second.secret);
			const code = new URL(approved.location!).searchParams.get("code")!;
			const granted = await exchange(second, {
				code,
				redirect_uri: "http://127.0.0.1:1456/oauth/callback",
				code_verifier: b.verifier,
			});
			assert.equal(granted.body.access_token, second.secret);
		} finally {
			await second.stop();
		}
	});
});
