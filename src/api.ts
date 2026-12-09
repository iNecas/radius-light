// The HTTP API: the owner's management requests (list, enroll, remove machines; JSON, authenticated by the shared
// secret) and the agents' OAuth token endpoint (enrollment-code redemption and refresh; form-encoded). Field spellings
// and grant names are those of Radius, which p4 and pi-env already speak.

import type { IncomingMessage, ServerResponse } from "node:http";
import { bearer, type Relay } from "./relay.ts";
import { ORGANIZATION_ID, OWNER_PRINCIPAL } from "./shared.ts";
import { ACCESS_TOKEN_SECONDS, isMachineName, isServerId, type Store } from "./store.ts";

/** What the API works with. */
export type ApiContext = {
	readonly store: Store;
	readonly relay: Relay;
	/** The gateway origin agents are told to use. */
	readonly gateway: string;
	/** Whether a request carries the shared secret. */
	readonly authorized: (request: IncomingMessage) => boolean;
};

/** Answers one HTTP request. A storage failure rejects, after the response was failed, for the service to stop. */
export async function handleRequest(request: IncomingMessage, response: ServerResponse, context: ApiContext): Promise<void> {
	const url = new URL(request.url ?? "/", "http://relay");
	const route = `${request.method} ${url.pathname}`;
	try {
		if (route === "POST /v1/oauth/token") return await token(request, response, context);
		const removal = /^\/v1\/pi\/servers\/([^/]+)\/([^/]+)$/.exec(url.pathname);
		const managed = route === "GET /v1/pi/servers" || route === "POST /v1/pi/servers/enrollments";
		if (!managed && !(request.method === "DELETE" && removal !== null)) return json(response, 404, error("not_found"));
		if (!context.authorized(request)) return json(response, 401, error("invalid_token"));
		if (route === "GET /v1/pi/servers") return list(url, response, context);
		if (route === "POST /v1/pi/servers/enrollments") return await enroll(request, response, context);
		return remove(removal?.[1] ?? "", removal?.[2] ?? "", response, context);
	} catch (failure) {
		if (failure instanceof BodyTooLarge) return json(response, 413, error("request_too_large"), true);
		if (!response.headersSent) json(response, 500, error("internal_error"), true);
		throw failure;
	}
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
			organization: { id: ORGANIZATION_ID },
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

const CODE_GRANT = "urn:radius:params:oauth:grant-type:enrollment_code";
const TOKEN_FIELDS = { token_type: "Bearer", expires_in: ACCESS_TOKEN_SECONDS, scope: "host offline_access" } as const;

/** `POST /v1/oauth/token`: redeems an enrollment code or refreshes an access token, for the client `pi-env`. */
async function token(request: IncomingMessage, response: ServerResponse, context: ApiContext): Promise<void> {
	const text = await readBody(request);
	const type = (request.headers["content-type"] ?? "").split(";")[0]?.trim().toLowerCase();
	if (type !== "application/x-www-form-urlencoded") return oauthError(response, "invalid_request", "expected a form body");
	const form = new URLSearchParams(text);
	const field = (name: string): string | undefined | null => {
		const values = form.getAll(name);
		return values.length > 1 ? null : values[0];
	};
	if (field("client_id") !== "pi-env") return oauthError(response, "invalid_client", "unknown client");
	const grant = field("grant_type");
	if (grant === CODE_GRANT) {
		const code = field("code");
		const serverId = field("server_id");
		const name = field("name");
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
		const refreshToken = field("refresh_token");
		if (!refreshToken) return oauthError(response, "invalid_request", "refresh_token is required");
		const accessToken = context.store.refresh(refreshToken);
		if (accessToken === undefined) return oauthError(response, "invalid_grant", "the refresh token is not valid");
		return json(response, 200, { access_token: accessToken, ...TOKEN_FIELDS });
	}
	if (!grant) return oauthError(response, "invalid_request", "grant_type is required");
	oauthError(response, "unsupported_grant_type", "unsupported grant type");
}

/** The largest request body accepted. */
const MAX_BODY_BYTES = 16 * 1024;

class BodyTooLarge extends Error {}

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

/** `text` as one POSIX shell word. */
function shellQuote(text: string): string {
	return `'${text.replaceAll("'", `'\\''`)}'`;
}

/** `text` as one PowerShell word: a single-quoted string, whose quote characters (also the typographic ones) double. */
function powerShellQuote(text: string): string {
	return `'${text.replace(/['\u2018\u2019\u201a\u201b]/g, (quote) => quote + quote)}'`;
}
