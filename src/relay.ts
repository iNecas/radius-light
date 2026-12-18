// The relay: agents' host sockets (`pi-server.host.v6`, falling back to `pi-server.host.v5`), clients' channels
// (`pi-server.client.v2`) and agents' channel sockets (`pi-server.channel.v1`). A client's upgrade is announced to its
// machine's current host as a pending session; the agent's matching channel socket completes it, and from then on the
// two sockets are piped unchanged (message boundaries, text and binary, close codes) with backpressure. The relay
// never reads the pi-env stream itself. A host that asks for channel tickets (`?channel_tickets=1`) gets a single-use
// one in each `connection_open` and pairs its channel socket by it (the `x-radius-channel-ticket` header), without a
// bearer; the bearer path stays open to every host.

import { randomUUID } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { STATUS_CODES } from "node:http";
import type { Duplex } from "node:stream";
import { type RawData, WebSocket, WebSocketServer } from "ws";
import { OWNER_PRINCIPAL } from "./shared.ts";
import { isMachineName, newToken, type Store } from "./store.ts";

/** How the relay checks the shared secret and reports what happens. */
export type RelayContext = {
	readonly store: Store;
	/** Whether a request carries the shared secret. */
	readonly authorized: (request: IncomingMessage) => boolean;
	readonly log: (line: string) => void;
	/** Stops the service after a storage failure. */
	readonly fail: (error: unknown) => void;
};

/** The relay of one service: routes upgrades, reports machines online, ends their connections. */
export class Relay {
	readonly #context: RelayContext;
	/** The current host of each connected machine. */
	readonly #hosts = new Map<string, Host>();
	/** Sessions announced to a host whose channel socket has not arrived yet, by connection ID. */
	readonly #pending = new Map<string, Session>();
	/** The single-use ticket of each pending session announced to a host that asked for them. */
	readonly #tickets = new Map<string, Session>();
	readonly #hostServer = socketServer(HOST_PROTOCOLS, MAX_CONTROL_BYTES);
	readonly #clientServer = socketServer([CLIENT_PROTOCOL], MAX_MESSAGE_BYTES);
	readonly #channelServer = socketServer([CHANNEL_PROTOCOL], MAX_MESSAGE_BYTES);
	readonly #heartbeat: NodeJS.Timeout;

	constructor(context: RelayContext) {
		this.#context = context;
		this.#heartbeat = setInterval(() => this.#beat(), HEARTBEAT_TICK_MS);
	}

	/** Handles an HTTP upgrade: a host, a client or a channel socket; anything else is refused. */
	upgrade(request: IncomingMessage, socket: Duplex, head: Buffer): void {
		socket.on("error", () => socket.destroy());
		const path = new URL(request.url ?? "/", "http://relay").pathname;
		const protocols = offeredProtocols(request);
		const connect = /^\/v1\/servers\/([^/]+)\/connect$/.exec(path);
		const channel = /^\/v1\/servers\/([^/]+)\/channels\/([^/]+)$/.exec(path);
		if (connect !== null) {
			const serverId = connect[1] ?? "";
			const host = HOST_PROTOCOLS.find((protocol) => protocols.has(protocol));
			if ((host !== undefined) === protocols.has(CLIENT_PROTOCOL)) return refuse(socket, 400, "unsupported_protocol");
			if (host !== undefined) return this.#acceptHost(request, socket, head, serverId);
			return this.#announceClient(request, socket, head, serverId);
		}
		if (channel !== null) {
			if (!protocols.has(CHANNEL_PROTOCOL)) return refuse(socket, 400, "unsupported_protocol");
			return this.#acceptChannel(request, socket, head, channel[1] ?? "", channel[2] ?? "");
		}
		refuse(socket, 404, "not_found");
	}

	/** Whether machine `serverId`'s agent is connected. */
	online(serverId: string): boolean {
		return this.#hosts.has(serverId);
	}

	/** Ends every connection of the removed machine `serverId`: its host, pending sessions (404) and channels. */
	removed(serverId: string): void {
		const host = this.#hosts.get(serverId);
		if (host === undefined) return;
		this.#hosts.delete(serverId);
		this.#endSessions(host, "removed");
		host.socket.close(1008, "Server removed");
	}

	/** Ends every connection (pending upgrades 503) and stops the heartbeat; resolves once all sockets are closed. */
	async close(): Promise<void> {
		clearInterval(this.#heartbeat);
		for (const host of [...this.#hosts.values()]) {
			this.#hosts.delete(host.serverId);
			this.#seen(host.serverId, undefined);
			this.#endSessions(host, "shutdown");
			host.socket.close(1001, "Relay shutting down");
		}
		const servers = [this.#hostServer, this.#clientServer, this.#channelServer];
		const closing = servers.flatMap((server) => [...server.clients]);
		await Promise.race([
			Promise.all(closing.map((socket) => closed(socket))),
			new Promise((resolve) => setTimeout(resolve, CLOSE_GRACE_MS)),
		]);
		for (const socket of closing) socket.terminate();
		for (const server of servers) server.close();
	}

	/** An agent's host socket for machine `serverId`, authenticated by that machine's access token. */
	#acceptHost(request: IncomingMessage, socket: Duplex, head: Buffer, serverId: string): void {
		const refusal = this.#machineRefusal(request, serverId);
		if (refusal !== undefined) return refuse(socket, refusal.status, refusal.code);
		const query = new URL(request.url ?? "/", "http://relay").searchParams;
		const name = query.get("name") ?? undefined;
		if (name !== undefined && !isMachineName(name)) return refuse(socket, 400, "invalid_name");
		const tickets = query.get("channel_tickets") === "1";
		const previous = this.#hosts.get(serverId);
		if (previous !== undefined && query.get("replace") !== "1") return refuse(socket, 409, "host_already_connected");
		this.#hostServer.handleUpgrade(request, socket, head, (ws) => {
			const host: Host = { serverId, socket: ws, sessions: new Set(), lastInbound: Date.now(), lastPing: 0, tickets };
			const replaced = this.#hosts.get(serverId);
			this.#hosts.set(serverId, host);
			if (replaced !== undefined) {
				this.#endSessions(replaced, "host-lost");
				replaced.socket.close(1012, "Server host replaced");
			}
			ws.on("message", (data, binary) => this.#control(host, data, binary));
			ws.on("ping", () => (host.lastInbound = Date.now()));
			ws.on("pong", () => (host.lastInbound = Date.now()));
			ws.on("error", () => {});
			ws.on("close", () => this.#hostClosed(host));
			this.#context.log(`host connected: ${serverId}${replaced === undefined ? "" : " (replaced the previous host)"}`);
			this.#seen(serverId, name);
		});
	}

	/** A client's channel to machine `serverId`: announced to its host, upgraded once the agent's channel arrives. */
	#announceClient(request: IncomingMessage, socket: Duplex, head: Buffer, serverId: string): void {
		if (!this.#context.authorized(request)) return refuse(socket, 401, "invalid_token");
		if (!this.#context.store.has(serverId)) return refuse(socket, 404, "server_not_found");
		const host = this.#hosts.get(serverId);
		if (host === undefined) return refuse(socket, 503, "server_offline");
		if (host.sessions.size >= MAX_SESSIONS) return refuse(socket, 503, "too_many_sessions");
		const id = randomUUID();
		const ticket = host.tickets ? newToken("rlt") : undefined;
		const pending: Pending = { kind: "pending", request, socket, head, timer: undefined };
		const session: Session = { id, host, state: pending, ticket };
		pending.timer = setTimeout(() => this.#failPending(session, 504, "pairing_timeout", true), PAIRING_TIMEOUT_MS);
		host.sessions.add(session);
		this.#pending.set(id, session);
		if (ticket !== undefined) this.#tickets.set(ticket, session);
		// Nothing reads a waiting upgrade, so it is read here to notice a client that goes away; bytes sent before the
		// upgrade completes are kept for the WebSocket.
		socket.on("data", (chunk: Buffer) => {
			pending.head = Buffer.concat([pending.head, chunk]);
			if (pending.head.length > MAX_EARLY_BYTES) socket.destroy();
		});
		socket.on("close", () => this.#clientGone(session));
		socket.on("end", () => socket.destroy());
		send(host, {
			version: 2,
			type: "connection_open",
			connection_id: id,
			kind: "ws",
			principal: OWNER_PRINCIPAL,
			...(ticket === undefined ? {} : { channel_ticket: ticket }),
		});
	}

	/**
	 * An agent's channel socket for a pending session of machine `serverId` and its current host: paired by the relay's
	 * single-use ticket when it carries one (a host that asked for tickets), else by that machine's access token and the
	 * connection id in its path. A ticket the relay did not issue, or whose session is gone, is refused so the agent
	 * retries with its bearer; a spent ticket is refused the same way.
	 */
	#acceptChannel(request: IncomingMessage, socket: Duplex, head: Buffer, serverId: string, id: string): void {
		const ticket = channelTicket(request);
		const byTicket = ticket === undefined ? undefined : this.#tickets.get(ticket);
		if (
			ticket !== undefined &&
			(byTicket === undefined || byTicket.state.kind !== "pending" || byTicket.host.serverId !== serverId || byTicket.id !== id)
		)
			return refuse(socket, 401, "invalid_ticket");
		if (ticket === undefined) {
			const refusal = this.#machineRefusal(request, serverId);
			if (refusal !== undefined) return refuse(socket, refusal.status, refusal.code);
		}
		const session = byTicket ?? this.#pending.get(id);
		if (session === undefined || session.state.kind !== "pending") return refuse(socket, 404, "channel_not_found");
		// The channel must come from the machine and the host generation the session was announced to.
		if (session.host.serverId !== serverId || this.#hosts.get(serverId) !== session.host)
			return refuse(socket, 404, "channel_not_found");
		const pending = session.state;
		this.#pending.delete(id);
		if (session.ticket !== undefined) this.#tickets.delete(session.ticket);
		clearTimeout(pending.timer);
		// `ws` attaches its own reader synchronously below; the bytes read so far go with `pending.head`.
		pending.socket.removeAllListeners("data");
		pending.socket.removeAllListeners("end");
		let channel: WebSocket | undefined;
		// Without `verifyClient`, `ws` completes a valid upgrade synchronously: no callback means it refused the handshake.
		this.#channelServer.handleUpgrade(request, socket, head, (ws) => (channel = ws));
		if (channel === undefined) return this.#failPending(session, 502, "channel_failed", true);
		let client: WebSocket | undefined;
		this.#clientServer.handleUpgrade(pending.request, pending.socket, pending.head, (ws) => (client = ws));
		if (client === undefined) {
			channel.close(1011, "Client handshake failed");
			session.state = { kind: "ended" };
			session.host.sessions.delete(session);
			return;
		}
		session.state = { kind: "active", client, channel };
		const end = () => {
			if (session.state.kind === "ended") return;
			session.state = { kind: "ended" };
			session.host.sessions.delete(session);
		};
		pipe(client, channel, end);
		pipe(channel, client, end);
	}

	/** Why a machine's access token may not open a socket of machine `serverId`; `undefined`: it may. */
	#machineRefusal(request: IncomingMessage, serverId: string): { status: number; code: string } | undefined {
		const token = bearer(request);
		const machine = token === undefined ? undefined : this.#context.store.machineOfAccess(token);
		if (machine === undefined) return { status: 401, code: "invalid_token" };
		if (machine !== serverId) return { status: 403, code: "forbidden" };
		return undefined;
	}

	/** One message from a host: a version-2 control (`ping`, `pong`, `connection_close`); anything else is fatal to it. */
	#control(host: Host, data: RawData, binary: boolean): void {
		host.lastInbound = Date.now();
		const control = binary ? undefined : parseControl(data);
		if (control === undefined) {
			host.socket.close(1002, "Server host protocol error");
			return;
		}
		if (control.type === "ping") send(host, { version: 2, type: "pong" });
		if (control.type !== "connection_close") return;
		// A close for a session that has already ended is late, not an error.
		const session = [...host.sessions].find((candidate) => candidate.id === control.id);
		if (session?.state.kind === "pending") {
			this.#failPending(session, control.code === 1008 ? 403 : 502, "refused_by_agent", false);
		} else if (session?.state.kind === "active") {
			const code = control.code !== undefined && sendableCode(control.code) ? control.code : 1000;
			session.state.client.close(code);
			session.state.channel.close(code);
		}
	}

	/** A host socket closed: its sessions end; a current host's disconnection is recorded. */
	#hostClosed(host: Host): void {
		this.#endSessions(host, "host-lost");
		if (this.#hosts.get(host.serverId) !== host) return;
		this.#hosts.delete(host.serverId);
		this.#context.log(`host disconnected: ${host.serverId}`);
		this.#seen(host.serverId, undefined);
	}

	/** Records a host connection or disconnection; a failed write stops the service. */
	#seen(serverId: string, name: string | undefined): void {
		try {
			this.#context.store.seen(serverId, name);
		} catch (error) {
			this.#context.fail(error);
		}
	}

	/** Ends every session of `host`: pending ones refused, active ones closed as `why` says. */
	#endSessions(host: Host, why: "host-lost" | "removed" | "shutdown"): void {
		for (const session of [...host.sessions]) {
			if (session.state.kind === "pending") {
				this.#failPending(session, why === "removed" ? 404 : 503, why === "removed" ? "server_not_found" : why, false);
			} else if (session.state.kind === "active") {
				const { code, reason } = SESSION_ENDS[why];
				session.state.client.close(code, reason);
				session.state.channel.close(code, reason);
				session.state = { kind: "ended" };
				host.sessions.delete(session);
			}
		}
	}

	/** Refuses a pending session's client upgrade with `status`; `notifyHost` tells the agent it is over. */
	#failPending(session: Session, status: number, code: string, notifyHost: boolean): void {
		if (session.state.kind !== "pending") return;
		const { socket, timer } = session.state;
		clearTimeout(timer);
		this.#forget(session);
		if (notifyHost) send(session.host, { version: 2, type: "connection_close", connection_id: session.id });
		refuse(socket, status, code);
	}

	/** A pending client went away before its channel arrived: the session is released and the agent told. */
	#clientGone(session: Session): void {
		if (session.state.kind !== "pending") return;
		clearTimeout(session.state.timer);
		this.#forget(session);
		send(session.host, { version: 2, type: "connection_close", connection_id: session.id });
	}

	#forget(session: Session): void {
		session.state = { kind: "ended" };
		session.host.sessions.delete(session);
		this.#pending.delete(session.id);
		if (session.ticket !== undefined) this.#tickets.delete(session.ticket);
	}

	/** Pings hosts idle for HEARTBEAT_IDLE_MS; cuts those silent for HEARTBEAT_TIMEOUT_MS. */
	#beat(): void {
		const now = Date.now();
		for (const host of this.#hosts.values()) {
			if (now - host.lastInbound >= HEARTBEAT_TIMEOUT_MS) {
				host.socket.terminate();
			} else if (now - Math.max(host.lastInbound, host.lastPing) >= HEARTBEAT_IDLE_MS) {
				host.lastPing = now;
				send(host, { version: 2, type: "ping" });
			}
		}
	}
}

/** One host connection: a generation of a machine's agent. */
type Host = {
	readonly serverId: string;
	readonly socket: WebSocket;
	/** Its pending and active sessions. */
	readonly sessions: Set<Session>;
	/** Whether it asked for single-use channel tickets. */
	readonly tickets: boolean;
	lastInbound: number;
	lastPing: number;
};

/** A client's session with a host, from its announcement until either side closes. */
type Session = {
	readonly id: string;
	readonly host: Host;
	state: Pending | Active | { kind: "ended" };
	/** The relay's single-use ticket the announcement carried, when its host asked for one. */
	readonly ticket: string | undefined;
};

type Pending = {
	kind: "pending";
	readonly request: IncomingMessage;
	readonly socket: Duplex;
	head: Buffer;
	timer: NodeJS.Timeout | undefined;
};

type Active = { kind: "active"; readonly client: WebSocket; readonly channel: WebSocket };

/** The host subprotocols, newest first: the relay speaks the newest a host offers. */
const HOST_PROTOCOLS = ["pi-server.host.v6", "pi-server.host.v5"] as const;
const CLIENT_PROTOCOL = "pi-server.client.v2";
const CHANNEL_PROTOCOL = "pi-server.channel.v1";
/** The largest host control message; a larger one closes the host with 1009. */
const MAX_CONTROL_BYTES = 16 * 1024;
/** The largest relayed message, as documented for pi-env; a larger one closes the session with 1009. */
const MAX_MESSAGE_BYTES = 32 * 1024 * 1024;
/** Pending plus active sessions per machine. */
const MAX_SESSIONS = 32;
/** How long a client's upgrade waits for the agent's channel: below p4's 10-second handshake timeout. */
const PAIRING_TIMEOUT_MS = 5_000;
/** Bytes a client may send before its upgrade completes (a client waits for the 101 first). */
const MAX_EARLY_BYTES = 64 * 1024;
const HEARTBEAT_TICK_MS = 5_000;
const HEARTBEAT_IDLE_MS = 30_000;
const HEARTBEAT_TIMEOUT_MS = 60_000;
/** How long shutdown waits for close handshakes before cutting sockets. */
const CLOSE_GRACE_MS = 1_000;

/** How sessions end when their host goes away. */
const SESSION_ENDS = {
	"host-lost": { code: 1001, reason: "Server host disconnected" },
	removed: { code: 1008, reason: "Server removed" },
	shutdown: { code: 1001, reason: "Relay shutting down" },
} as const;

/** A WebSocket server for upgrades routed to it, speaking the newest of `protocols` offered, with messages of at
 * most `maxPayload` bytes. */
function socketServer(protocols: readonly string[], maxPayload: number): WebSocketServer {
	return new WebSocketServer({
		noServer: true,
		maxPayload,
		perMessageDeflate: false,
		handleProtocols: (offered) => protocols.find((protocol) => offered.has(protocol)) ?? false,
	});
}

/** The subprotocols an upgrade offers. */
function offeredProtocols(request: IncomingMessage): Set<string> {
	const header = request.headers["sec-websocket-protocol"] ?? "";
	return new Set(header.split(",").map((protocol) => protocol.trim()).filter((protocol) => protocol !== ""));
}

/** The bearer token of a request, if it has one. */
export function bearer(request: IncomingMessage): string | undefined {
	const match = /^Bearer (\S+)$/.exec(request.headers.authorization ?? "");
	return match?.[1];
}

/** The single-use channel ticket of an upgrade, when it carries one; a repeated header is not one. */
function channelTicket(request: IncomingMessage): string | undefined {
	const header = request.headers["x-radius-channel-ticket"];
	return typeof header === "string" ? header : undefined;
}

/** Refuses an upgrade with `status` and a JSON error `code`, then ends the connection. */
function refuse(socket: Duplex, status: number, code: string): void {
	if (socket.destroyed) return;
	const body = JSON.stringify({ error: { code } });
	socket.end(
		`HTTP/1.1 ${status} ${STATUS_CODES[status] ?? ""}\r\nContent-Type: application/json\r\n` +
			`Content-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
		() => socket.destroy(),
	);
}

/** Sends a control message to a host, if it is still open. */
function send(host: Host, control: Record<string, unknown>): void {
	if (host.socket.readyState === WebSocket.OPEN) host.socket.send(JSON.stringify(control));
}

/** A validated host control message; `undefined` for a malformed or unsupported one. */
function parseControl(
	data: RawData,
): { type: "ping" | "pong" } | { type: "connection_close"; id: string; code: number | undefined } | undefined {
	let value: unknown;
	try {
		value = JSON.parse(data.toString());
	} catch {
		return undefined;
	}
	// Wire input from the agent: checked field by field.
	if (typeof value !== "object" || value === null || Array.isArray(value)) return undefined;
	const control = value as Record<string, unknown>;
	if (control.version !== 2) return undefined;
	if (control.type === "ping" || control.type === "pong") return { type: control.type };
	if (control.type !== "connection_close") return undefined;
	const id = control.connection_id;
	const code = control.code;
	if (typeof id !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id))
		return undefined;
	if (code !== undefined && !(Number.isInteger(code) && (code as number) >= 0 && (code as number) <= 65535))
		return undefined;
	return { type: "connection_close", id, code: code as number | undefined };
}

/** Whether `code` may be sent in a close frame. */
function sendableCode(code: number): boolean {
	return (code >= 1000 && code <= 1014 && code !== 1004 && code !== 1005 && code !== 1006) || (code >= 3000 && code <= 4999);
}

/** Outstanding bytes towards a destination at which its source stops being read, and when it resumes. */
const PAUSE_BYTES = 1024 * 1024;
const RESUME_BYTES = 256 * 1024;

/**
 * Passes `from`'s messages to `to` unchanged, reading `from` only while `to` takes them, and its close (or a message
 * over the size limit) on with a valid close code; `end` runs once either side closes.
 */
function pipe(from: WebSocket, to: WebSocket, end: () => void): void {
	let outstanding = 0;
	from.on("message", (data: Buffer, binary) => {
		if (to.readyState !== WebSocket.OPEN) return;
		outstanding += data.length;
		to.send(data, { binary }, () => {
			outstanding -= data.length;
			if (from.isPaused && outstanding <= RESUME_BYTES) from.resume();
		});
		if (outstanding > PAUSE_BYTES) from.pause();
	});
	from.on("error", (error: Error & { code?: string }) => {
		if (error.code === "WS_ERR_UNSUPPORTED_MESSAGE_LENGTH") to.close(1009, "Message too big");
	});
	from.on("close", (code, reason) => {
		end();
		const forwarded = code === 1005 ? 1000 : code === 1006 ? 1011 : code;
		if (to.readyState === WebSocket.OPEN || to.readyState === WebSocket.CONNECTING) to.close(forwarded, reason);
	});
}

/** Resolves once `socket` is closed. */
function closed(socket: WebSocket): Promise<void> {
	if (socket.readyState === WebSocket.CLOSED) return Promise.resolve();
	return new Promise((resolve) => socket.once("close", () => resolve()));
}
