// The HTTP API: the owner's management requests (list, enroll, remove machines; JSON, authenticated by the shared
// secret), the OAuth token endpoint (form-encoded) for agents (client `pi-env`: enrollment-code redemption and refresh)
// and for p4 (client `pi-gateway`: device-code and browser sign-ins and refresh), and p4's sign-in surface: the OAuth
// config `GET /v1/oauth` points at, the browser flow's authorization page `/authorize`, the device flow's start and the
// owner's approval page `/device`, and who the shared secret is (`/v1/context`). Field spellings and grant names are
// those of Radius, which p4 and pi-env already speak. p4's credential is the shared secret itself.

import type { IncomingMessage, ServerResponse } from "node:http";
import type { Relay } from "./relay.ts";
import { ORGANIZATION_ID, ORGANIZATION_NAME, OWNER_PRINCIPAL } from "./shared.ts";
import { SIGN_IN_SECONDS, type SignIns } from "./sign-ins.ts";
import { ACCESS_TOKEN_SECONDS, isMachineName, isServerId, type Store } from "./store.ts";

/** What the API works with. */
export type ApiContext = {
	readonly store: Store;
	readonly relay: Relay;
	readonly signIns: SignIns;
	/** The gateway origin agents and p4 are told to use. */
	readonly gateway: string;
	/** The shared secret: what a p4 sign-in yields as its access and refresh token. */
	readonly secret: string;
	/** Whether `candidate` is the shared secret. */
	readonly isSecret: (candidate: string) => boolean;
	/** Whether a request carries the shared secret. */
	readonly authorized: (request: IncomingMessage) => boolean;
};

/** Answers one HTTP request. A storage failure rejects, after the response was failed, for the service to stop. */
export async function handleRequest(request: IncomingMessage, response: ServerResponse, context: ApiContext): Promise<void> {
	const url = new URL(request.url ?? "/", "http://relay");
	const route = `${request.method} ${url.pathname}`;
	try {
		if (route === "POST /v1/oauth/token") return await token(request, response, context);
		if (route === "GET /v1/oauth") return discovery(response, context);
		if (route === "POST /v1/oauth/device") return await startSignIn(request, response, context);
		if (route === "GET /authorize") return authorizePage(url, response, context);
		if (route === "POST /authorize") return await approveBrowser(request, response, context);
		if (route === "GET /device") return page(response, 200, approvalForm(""));
		if (route === "POST /device") return await approve(request, response, context);
		const removal = /^\/v1\/pi\/servers\/([^/]+)\/([^/]+)$/.exec(url.pathname);
		const managed = url.pathname === "/mcp" || route === "GET /v1/pi/servers" || route === "POST /v1/pi/servers/enrollments" || route === "GET /v1/context";
		if (!managed && !(request.method === "DELETE" && removal !== null)) return json(response, 404, error("not_found"));
		if (!context.authorized(request)) return json(response, 401, error("invalid_token"));
		if (url.pathname === "/mcp") return await mcp(request, response);
		if (route === "GET /v1/context") return whoAmI(response);
		if (route === "GET /v1/pi/servers") return list(url, response, context);
		if (route === "POST /v1/pi/servers/enrollments") return await enroll(request, response, context);
		return remove(removal?.[1] ?? "", removal?.[2] ?? "", response, context);
	} catch (failure) {
		if (failure instanceof BodyTooLarge) return json(response, 413, error("request_too_large"), true);
		if (!response.headersSent) json(response, 500, error("internal_error"), true);
		throw failure;
	}
}

/** A sessionless MCP stub for p4's built-in Radius connection: a handshake and no tools. */
async function mcp(request: IncomingMessage, response: ServerResponse): Promise<void> {
	// No server-to-client event stream or session to delete.
	if (request.method !== "POST") {
		response.writeHead(405, { allow: "POST" }).end();
		return;
	}
	const text = await readBody(request);
	let body: unknown;
	try {
		body = JSON.parse(text);
	} catch {
		return json(response, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
	}
	if (typeof body !== "object" || body === null || Array.isArray(body))
		return json(response, 400, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } });
	const { jsonrpc, id, method } = body as { jsonrpc?: unknown; id?: unknown; method?: unknown };
	if (jsonrpc !== "2.0" || typeof method !== "string" || (id !== undefined && typeof id !== "string" && typeof id !== "number"))
		return json(response, 400, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } });
	if (id === undefined) {
		response.writeHead(202).end();
		return;
	}
	let result: unknown;
	switch (method) {
		case "initialize":
			result = { protocolVersion: "2025-11-25", capabilities: { tools: {} }, serverInfo: { name: "radius-light", version: "0.1.0" } };
			break;
		case "tools/list":
			result = { tools: [] };
			break;
		case "ping":
			result = {};
			break;
		default:
			return json(response, 200, { jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } });
	}
	json(response, 200, { jsonrpc: "2.0", id, result });
}

/** `GET /v1/pi/servers[?kind=env]`: the registered machines, each online while its agent is connected. */
function list(url: URL, response: ServerResponse, context: ApiContext): void {
	const kind = url.searchParams.get("kind");
	const machines = kind === null || kind === "env" ? context.store.machines() : [];
	json(response, 200, {
		servers: machines.map((machine) => ({
			serverId: machine.serverId,
			kind: "env",
			...(machine.name === undefined ? {} : { name: machine.name }),
			organization: { id: ORGANIZATION_ID, name: ORGANIZATION_NAME },
			status: context.relay.online(machine.serverId) ? "online" : "offline",
			lastSeenAt: machine.lastSeenAt,
		})),
	});
}

/** `POST /v1/pi/servers/enrollments` `{ name? }`: a single-use code with the commands that enroll an installed pi-env. */
async function enroll(request: IncomingMessage, response: ServerResponse, context: ApiContext): Promise<void> {
	const text = await readBody(request);
	let body: unknown;
	try {
		body = text === "" ? {} : JSON.parse(text);
	} catch {
		return json(response, 400, error("invalid_json"));
	}
	// Wire input: an object with an optional name.
	if (typeof body !== "object" || body === null || Array.isArray(body)) return json(response, 400, error("invalid_body"));
	const name = (body as { name?: unknown }).name;
	if (name !== undefined && !(typeof name === "string" && isMachineName(name)))
		return json(response, 400, error("invalid_name"));
	const { code, expiresAt } = context.store.issueCode(name);
	const args = ["--gateway", context.gateway, "--code", code, ...(name === undefined ? [] : ["--name", name])];
	json(response, 201, {
		code,
		expires_at: new Date(expiresAt).toISOString(),
		install: {
			sh: ["pi-env", "install", ...args.map((arg, index) => (index % 2 === 0 ? arg : shellQuote(arg)))].join(" "),
			ps1: ["pi-env", "install", ...args.map((arg, index) => (index % 2 === 0 ? arg : powerShellQuote(arg)))].join(" "),
		},
	});
}

/** `DELETE /v1/pi/servers/{organization}/{server}`: removes the machine and ends its connections (204), else 404. */
function remove(organization: string, serverId: string, response: ServerResponse, context: ApiContext): void {
	if (organization !== ORGANIZATION_ID || !context.store.remove(serverId)) return json(response, 404, error("server_not_found"));
	context.relay.removed(serverId);
	response.writeHead(204).end();
}

/** `POST /v1/oauth/token`: the grants of agents (client `pi-env`) and of p4 (client `pi-gateway`), kept apart. */
async function token(request: IncomingMessage, response: ServerResponse, context: ApiContext): Promise<void> {
	const form = await readForm(request);
	if (form === undefined) return oauthError(response, "invalid_request", "expected a form body");
	const client = field(form, "client_id");
	if (client === AGENT_CLIENT) return agentToken(form, response, context);
	if (client === OWNER_CLIENT) return ownerToken(form, response, context);
	oauthError(response, "invalid_client", "unknown client");
}

const AGENT_CLIENT = "pi-env";
const CODE_GRANT = "urn:radius:params:oauth:grant-type:enrollment_code";
const TOKEN_FIELDS = { token_type: "Bearer", expires_in: ACCESS_TOKEN_SECONDS, scope: "host offline_access" } as const;

/** An agent's token request: redeems an enrollment code or refreshes an access token. */
function agentToken(form: URLSearchParams, response: ServerResponse, context: ApiContext): void {
	const grant = field(form, "grant_type");
	if (grant === CODE_GRANT) {
		const code = field(form, "code");
		const serverId = field(form, "server_id");
		const name = field(form, "name");
		if (!code || !serverId || !isServerId(serverId)) return oauthError(response, "invalid_request", "code and server_id are required");
		if (name === null || (name !== undefined && !isMachineName(name))) return oauthError(response, "invalid_request", "invalid name");
		const redemption = context.store.redeem(code, serverId, name);
		if (redemption.kind === "invalid-grant") return oauthError(response, "invalid_grant", "the code is not valid");
		if (redemption.kind === "claimed") return oauthError(response, "server_id_claimed", "the server ID is taken");
		return json(response, 200, {
			access_token: redemption.credentials.accessToken,
			refresh_token: redemption.credentials.refreshToken,
			...TOKEN_FIELDS,
			server_id: serverId,
			organization_id: ORGANIZATION_ID,
			principal_id: OWNER_PRINCIPAL.id,
		});
	}
	if (grant === "refresh_token") {
		const refreshToken = field(form, "refresh_token");
		if (!refreshToken) return oauthError(response, "invalid_request", "refresh_token is required");
		const accessToken = context.store.refresh(refreshToken);
		if (accessToken === undefined) return oauthError(response, "invalid_grant", "the refresh token is not valid");
		return json(response, 200, { access_token: accessToken, ...TOKEN_FIELDS });
	}
	if (!grant) return oauthError(response, "invalid_request", "grant_type is required");
	oauthError(response, "unsupported_grant_type", "unsupported grant type");
}

const OWNER_CLIENT = "pi-gateway";
const OWNER_SCOPES = new Set(["gateway", "offline_access"]);

/** `GET /v1/oauth`: p4's browser sign-in discovers its authorization page here. */
function discovery(response: ServerResponse, context: ApiContext): void {
	json(response, 200, { authorizationEndpoint: `${context.gateway}/authorize` });
}

/** What p4's authorize URL asks for: its return address, PKCE challenge and state; anything else: `undefined`. */
type BrowserAsk = { readonly redirect: string; readonly challenge: string; readonly state: string };

/** The browser sign-in p4's authorize URL asks for; `undefined` when it is not one p4 (or its like) sends. */
function browserAsk(url: URL): BrowserAsk | undefined {
	const ask = url.searchParams;
	if (ask.get("response_type") !== "code" || ask.get("client_id") !== OWNER_CLIENT) return undefined;
	const scope = ask.get("scope");
	if (scope === null || (scope !== undefined && !scope.split(" ").every((part) => OWNER_SCOPES.has(part))))
		return undefined;
	const redirect = ask.get("redirect_uri");
	if (redirect === null || !isLoopbackHttpUrl(redirect)) return undefined;
	const challenge = ask.get("code_challenge");
	if (challenge === null || !/^[A-Za-z0-9-_]{43,128}$/.test(challenge)) return undefined;
	if (ask.get("code_challenge_method") !== "S256") return undefined;
	return { redirect, challenge, state: ask.get("state") ?? "" };
}

/** Whether `text` is an `http`/`https` address on a loopback host, as p4's callback addresses are. */
function isLoopbackHttpUrl(text: string): boolean {
	let address: URL;
	try {
		address = new URL(text);
	} catch {
		return false;
	}
	if (address.protocol !== "http:" && address.protocol !== "https:") return false;
	if (address.username !== "" || address.password !== "") return false;
	const host = address.hostname.toLowerCase();
	return host === "localhost" || host === "[::1]" || (/^127(\.\d{1,3}){3}$/.test(host) && isLocalIPv4(host));
}

/** Whether `host` is a loopback IPv4 address (an integer in 127.0.0.0/8). */
function isLocalIPv4(host: string): boolean {
	const [first] = host.split(".").map(Number);
	return first === 127;
}

/** `GET /authorize` (client `pi-gateway`): p4's browser sign-in opens here; the owner approves it with the secret. */
function authorizePage(url: URL, response: ServerResponse, context: ApiContext): void {
	const ask = browserAsk(url);
	if (ask === undefined) return page(response, 400, browserForm("", NOT_A_P4_SIGN_IN), LOOPBACK_FORM_ACTION);
	page(response, 200, browserForm(context.signIns.startBrowser(ask.redirect, ask.challenge, ask.state), ""), LOOPBACK_FORM_ACTION);
}

/**
 * `POST /authorize` `request`, `secret`: the owner approves a p4 browser sign-in. Only from the page itself (a
 * browser's `Origin`, when sent, must be the gateway). The secret is checked first, so a wrong one tells nothing about
 * the attempt; neither is ever written back. Approval sends the browser back to the address the sign-in named, with
 * its authorization code and state.
 */
async function approveBrowser(request: IncomingMessage, response: ServerResponse, context: ApiContext): Promise<void> {
	const origin = request.headers.origin;
	const form = await readForm(request);
	const handle = form === undefined ? undefined : field(form, "request");
	const secret = form === undefined ? undefined : field(form, "secret");
	const retry = typeof handle === "string" && context.signIns.pendingBrowser(handle) ? handle : "";
	if (origin !== undefined && origin !== context.gateway)
		return page(response, 403, browserForm("", OTHER_ORIGIN), LOOPBACK_FORM_ACTION);
	if (typeof handle !== "string" || typeof secret !== "string" || !context.isSecret(secret))
		return page(response, 400, browserForm(retry, NOT_VALID), LOOPBACK_FORM_ACTION);
	const approved = context.signIns.approveBrowser(handle);
	if (approved === undefined) return page(response, 400, browserForm(retry, NOT_VALID), LOOPBACK_FORM_ACTION);
	const back = new URL(approved.redirect);
	back.searchParams.set("code", approved.code);
	back.searchParams.set("state", approved.state);
	response.writeHead(302, { location: back.href, "cache-control": "no-store" }).end();
}

/** `POST /v1/oauth/device` (client `pi-gateway`): starts a p4 sign-in the owner approves at `/device`. */
async function startSignIn(request: IncomingMessage, response: ServerResponse, context: ApiContext): Promise<void> {
	const form = await readForm(request);
	if (form === undefined) return oauthError(response, "invalid_request", "expected a form body");
	if (field(form, "client_id") !== OWNER_CLIENT) return oauthError(response, "invalid_client", "unknown client");
	const scope = field(form, "scope");
	if (scope === null || (scope !== undefined && !scope.split(" ").every((part) => OWNER_SCOPES.has(part))))
		return oauthError(response, "invalid_scope", "unsupported scope");
	const { deviceCode, userCode } = context.signIns.start();
	json(response, 200, {
		device_code: deviceCode,
		user_code: userCode,
		verification_uri: `${context.gateway}/device`,
		expires_in: SIGN_IN_SECONDS,
		interval: 1,
	});
}

const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";

/** How often p4 is told to refresh. The shared secret it gets does not expire; p4 refreshes on this schedule. */
const OWNER_REFRESH_SECONDS = 24 * 60 * 60;

/** p4's token request: redeems an approved sign-in (device or browser) or refreshes; either yields the current shared secret. */
function ownerToken(form: URLSearchParams, response: ServerResponse, context: ApiContext): void {
	const grant = field(form, "grant_type");
	const credential = { access_token: context.secret, refresh_token: context.secret, token_type: "Bearer", expires_in: OWNER_REFRESH_SECONDS };
	if (grant === DEVICE_GRANT) {
		const deviceCode = field(form, "device_code");
		if (!deviceCode) return oauthError(response, "invalid_request", "device_code is required");
		const poll = context.signIns.redeem(deviceCode);
		if (poll === "approved") return json(response, 200, credential);
		if (poll === "pending") return oauthError(response, "authorization_pending", "the sign-in is not approved yet");
		if (poll === "expired") return oauthError(response, "expired_token", "the sign-in expired");
		return oauthError(response, "invalid_grant", "the device code is not valid");
	}
	if (grant === "authorization_code") {
		const code = field(form, "code");
		const redirect = field(form, "redirect_uri");
		const verifier = field(form, "code_verifier");
		if (!code || !redirect || !verifier)
			return oauthError(response, "invalid_request", "code, redirect_uri and code_verifier are required");
		const exchange = context.signIns.exchange(code, redirect, verifier);
		if (exchange === "granted") return json(response, 200, credential);
		if (exchange === "expired") return oauthError(response, "expired_token", "the sign-in expired");
		return oauthError(response, "invalid_grant", "the code is not valid");
	}
	if (grant === "refresh_token") {
		const refreshToken = field(form, "refresh_token");
		if (!refreshToken) return oauthError(response, "invalid_request", "refresh_token is required");
		if (!context.isSecret(refreshToken)) return oauthError(response, "invalid_grant", "the refresh token is not valid");
		return json(response, 200, credential);
	}
	if (!grant) return oauthError(response, "invalid_request", "grant_type is required");
	oauthError(response, "unsupported_grant_type", "unsupported grant type");
}

/** `GET /v1/context` (with the shared secret): the fixed owner and organization, who p4's sign-in is. */
function whoAmI(response: ServerResponse): void {
	json(response, 200, {
		actor: { principal_id: OWNER_PRINCIPAL.id, principal_kind: OWNER_PRINCIPAL.kind },
		organization: { id: ORGANIZATION_ID, name: ORGANIZATION_NAME },
	});
}

/**
 * `POST /device` `user_code`, `secret`: the owner approves a p4 sign-in. Only from the page itself (a browser's
 * `Origin`, when sent, must be the gateway). The secret is checked first, so a wrong one tells nothing about the code;
 * neither is ever written back.
 */
async function approve(request: IncomingMessage, response: ServerResponse, context: ApiContext): Promise<void> {
	const origin = request.headers.origin;
	const form = await readForm(request);
	if (origin !== undefined && origin !== context.gateway) return page(response, 403, approvalForm(OTHER_ORIGIN));
	if (form === undefined) return page(response, 400, approvalForm(NOT_VALID));
	const userCode = field(form, "user_code");
	const secret = field(form, "secret");
	if (!userCode || !secret || !context.isSecret(secret) || !context.signIns.approve(userCode))
		return page(response, 400, approvalForm(NOT_VALID));
	page(response, 200, APPROVED);
}

/** The largest request body accepted. */
const MAX_BODY_BYTES = 16 * 1024;

class BodyTooLarge extends Error {}

/** A form-encoded request body; `undefined` for another content type. Over MAX_BODY_BYTES rejects with `BodyTooLarge`. */
async function readForm(request: IncomingMessage): Promise<URLSearchParams | undefined> {
	const text = await readBody(request);
	const type = (request.headers["content-type"] ?? "").split(";")[0]?.trim().toLowerCase();
	return type === "application/x-www-form-urlencoded" ? new URLSearchParams(text) : undefined;
}

/** A form field: its value, `undefined` when absent, `null` when repeated. */
function field(form: URLSearchParams, name: string): string | undefined | null {
	const values = form.getAll(name);
	return values.length > 1 ? null : values[0];
}

/** A request body as UTF-8 text; over MAX_BODY_BYTES rejects with `BodyTooLarge`. */
async function readBody(request: IncomingMessage): Promise<string> {
	if (Number(request.headers["content-length"] ?? 0) > MAX_BODY_BYTES) throw new BodyTooLarge();
	const chunks: Buffer[] = [];
	let size = 0;
	for await (const chunk of request as AsyncIterable<Buffer>) {
		size += chunk.length;
		if (size > MAX_BODY_BYTES) throw new BodyTooLarge();
		chunks.push(chunk);
	}
	return Buffer.concat(chunks).toString("utf8");
}

function error(code: string): { error: { code: string } } {
	return { error: { code } };
}

function oauthError(response: ServerResponse, code: string, description: string): void {
	json(response, 400, { error: code, error_description: description });
}

/** Answers with `body` as JSON, never cached; `close` ends the connection (for a body left unread). */
function json(response: ServerResponse, status: number, body: unknown, close = false): void {
	response.writeHead(status, {
		"content-type": "application/json",
		"cache-control": "no-store",
		...(status === 401 ? { "www-authenticate": "Bearer" } : {}),
		...(close ? { connection: "close" } : {}),
	});
	response.end(JSON.stringify(body));
}

const NOT_VALID = "The code or the secret is not valid.";
const NOT_A_P4_SIGN_IN = "This address does not carry a sign-in p4 started. Start the sign-in in p4 and open the address it shows.";
const OTHER_ORIGIN = "Open the address p4 showed and approve there.";

/** What the browser approval page's form may submit to: itself and the loopback addresses its approval sends the
 * browser back to (as `browserAsk` checked them to be, over `http` or `https`, on any port). A browser checks a form
 * submission's redirects against `form-action` too; `::1` needs no entry, as no callback of p4's flows uses it. */
const LOOPBACK_FORM_ACTION = "'self' http://localhost:* http://127.0.0.1:* https://localhost:* https://127.0.0.1:*";

/** The approval page, with `problem` (a fixed text, never request input) above the form when there is one. */
function approvalForm(problem: string): string {
	return `<h1>Approve a p4 sign-in</h1>
<p>A p4 Pi asks to sign in to this radius-light relay. Enter the code it shows and the relay's shared secret
(<code>RADIUS_LIGHT_SECRET</code>). Approving gives that Pi the shared secret: it can then manage the relay's
machines and open sessions on them.</p>
${problem === "" ? "" : `<p class="problem">${problem}</p>\n`}<form method="post" action="/device">
<label>Code <input name="user_code" required autocomplete="off" autocapitalize="characters" spellcheck="false"></label>
<label>Shared secret <input name="secret" type="password" required autocomplete="off"></label>
<button type="submit">Approve</button>
</form>`;
}

const APPROVED = `<h1>Sign-in approved</h1>
<p>Return to p4: it finishes signing in within a few seconds.</p>`;

/** The browser sign-in's approval page, with `problem` (a fixed text, never request input) above the form when there is
 * one; `handle` empty: no form (nothing to approve). */
function browserForm(handle: string, problem: string): string {
	return `<h1>Approve a p4 sign-in</h1>
<p>A p4 Pi asks to sign in to this radius-light relay. Enter the relay's shared secret
(<code>RADIUS_LIGHT_SECRET</code>). Approving gives that Pi the shared secret: it can then manage the relay's
machines and open sessions on them.</p>
${problem === "" ? "" : `<p class="problem">${problem}</p>\n`}${handle === "" ? "" : `<form method="post" action="/authorize">
<input type="hidden" name="request" value="${handle}">
<label>Shared secret <input name="secret" type="password" required autocomplete="off"></label>
<button type="submit">Approve</button>
</form>`}`;
}

/** Answers with an HTML page around `body`: no scripts, no framing, never cached. `formAction` widens what the
 * page's forms may submit to (the browser approval page's `LOOPBACK_FORM_ACTION`, since its approval sends the
 * browser back to a loopback address and a browser checks a form submission's redirects against `form-action`). */
function page(response: ServerResponse, status: number, body: string, formAction = "'self'"): void {
	response.writeHead(status, {
		"content-type": "text/html; charset=utf-8",
		"cache-control": "no-store",
		"content-security-policy": `default-src 'none'; style-src 'unsafe-inline'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`,
		"x-frame-options": "DENY",
		"x-content-type-options": "nosniff",
		// `no-referrer` also makes a browser's form POST carry `Origin: null`, failing our same-origin check.
		"referrer-policy": "same-origin",
	});
	response.end(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>radius-light</title>
<style>body{font-family:system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;line-height:1.5}
label{display:block;margin:1rem 0}input{display:block;width:100%;padding:.4rem;font-size:1rem;box-sizing:border-box}
button{padding:.5rem 1.2rem;font-size:1rem}.problem{color:#b00020}</style></head>
<body>
${body}
</body>
</html>
`);
}

/** `text` as one POSIX shell word. */
function shellQuote(text: string): string {
	return `'${text.replaceAll("'", `'\\''`)}'`;
}

/** `text` as one PowerShell word: a single-quoted string, whose quote characters (also the typographic ones) double. */
function powerShellQuote(text: string): string {
	return `'${text.replace(/['\u2018\u2019\u201a\u201b]/g, (quote) => quote + quote)}'`;
}
