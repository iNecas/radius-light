// Test harness: starts the `radius-light` executable on a free loopback port with a scratch state directory under
// `.tmp/` (`npm run clean` removes it), and plays p4 (management requests, client channels) and pi-env agents (token
// requests, host and channel sockets) against it.

import { type ChildProcess, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync } from "node:fs";
import { createServer } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { WebSocket } from "ws";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const EXECUTABLE = join(ROOT, "bin", "radius-light.js");

/** A new empty scratch directory. */
export function scratchDir(): string {
	const parent = join(ROOT, ".tmp");
	mkdirSync(parent, { recursive: true });
	return mkdtempSync(join(parent, "test-"));
}

/** A loopback port free right now. */
export async function freePort(): Promise<number> {
	const server = createServer();
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address();
	await new Promise((resolve) => server.close(resolve));
	if (address === null || typeof address === "string") throw new Error("no port");
	return address.port;
}

/** A finished run of the executable. */
export type Exit = { code: number | null; signal: NodeJS.Signals | null; stderr: string };

/** A running service process. */
export type Running = {
	readonly gateway: string;
	readonly secret: string;
	readonly stateDir: string;
	readonly child: ChildProcess;
	readonly exited: Promise<Exit>;
	stderr(): string;
	/** Sends `signal` (default SIGTERM) and waits for the exit. */
	stop(signal?: NodeJS.Signals): Promise<Exit>;
};

/** Options of a service start; anything absent gets a fresh value. */
export type StartOptions = { stateDir?: string; secret?: string; gateway?: string; port?: number };

/** Runs the executable with `env` until it exits (for startup failures). */
export function run(env: Record<string, string | undefined>): Promise<Exit> {
	return spawnService(env).exited;
}

/** Starts the service and waits until it listens; rejects with its output when it exits instead. */
export async function start(options: StartOptions = {}): Promise<Running> {
	const port = options.port ?? (await freePort());
	const gateway = options.gateway ?? `http://127.0.0.1:${port}`;
	const secret = options.secret ?? `secret-${randomUUID()}`;
	const stateDir = options.stateDir ?? join(scratchDir(), "state");
	const spawned = spawnService({
		RADIUS_LIGHT_GATEWAY: gateway,
		RADIUS_LIGHT_SECRET: secret,
		RADIUS_LIGHT_STATE_DIR: stateDir,
	});
	await Promise.race([
		spawned.listening,
		spawned.exited.then((exit) => {
			throw new Error(`radius-light exited (${exit.code}): ${exit.stderr}`);
		}),
	]);
	return {
		gateway: gateway.replace(/\/$/, ""),
		secret,
		stateDir,
		child: spawned.child,
		exited: spawned.exited,
		stderr: spawned.stderr,
		stop: (signal = "SIGTERM") => {
			spawned.child.kill(signal);
			return spawned.exited;
		},
	};
}

function spawnService(env: Record<string, string | undefined>) {
	const clean = { ...process.env };
	for (const name of ["RADIUS_LIGHT_GATEWAY", "RADIUS_LIGHT_SECRET", "RADIUS_LIGHT_STATE_DIR"]) delete clean[name];
	const child = spawn(process.execPath, [EXECUTABLE], { env: { ...clean, ...env }, stdio: ["ignore", "inherit", "pipe"] });
	let stderr = "";
	let listened: () => void = () => {};
	const listening = new Promise<void>((resolve) => (listened = resolve));
	child.stderr?.on("data", (chunk: Buffer) => {
		stderr += chunk.toString("utf8");
		if (stderr.includes("listening on")) listened();
	});
	const exited = new Promise<Exit>((resolve) =>
		child.on("exit", (code, signal) => resolve({ code, signal, stderr })),
	);
	return { child, listening, exited, stderr: () => stderr };
}

/** A JSON (or form) request to the service, with the shared secret unless `auth` says otherwise. */
export async function request(
	service: Running,
	method: string,
	path: string,
	options: { json?: unknown; form?: Record<string, string>; auth?: string | null; raw?: string } = {},
): Promise<{ status: number; body: any }> {
	const auth = options.auth === undefined ? service.secret : options.auth;
	const headers: Record<string, string> = auth === null ? {} : { authorization: `Bearer ${auth}` };
	let body: string | undefined = options.raw;
	if (options.json !== undefined) {
		headers["content-type"] = "application/json";
		body = JSON.stringify(options.json);
	}
	if (options.form !== undefined) {
		headers["content-type"] = "application/x-www-form-urlencoded";
		body = new URLSearchParams(options.form).toString();
	}
	const response = await fetch(`${service.gateway}${path}`, { method, headers, body });
	const text = await response.text();
	return { status: response.status, body: text === "" ? undefined : JSON.parse(text) };
}

/** A new enrollment code. */
export async function enrollmentCode(service: Running, name?: string): Promise<string> {
	const answer = await request(service, "POST", "/v1/pi/servers/enrollments", { json: name === undefined ? {} : { name } });
	if (answer.status !== 201) throw new Error(`enrollment failed: ${answer.status}`);
	return answer.body.code;
}

/** Redeems `code` as pi-env does. */
export function redeem(service: Running, code: string, serverId: string, name?: string) {
	const form: Record<string, string> = {
		grant_type: "urn:radius:params:oauth:grant-type:enrollment_code",
		client_id: "pi-env",
		code,
		server_id: serverId,
		...(name === undefined ? {} : { name }),
	};
	return request(service, "POST", "/v1/oauth/token", { form, auth: null });
}

/** Refreshes as pi-env does. */
export function refresh(service: Running, refreshToken: string) {
	const form = { grant_type: "refresh_token", refresh_token: refreshToken, client_id: "pi-env" };
	return request(service, "POST", "/v1/oauth/token", { form, auth: null });
}

/** A registered machine's ID and credentials. */
export type Machine = { serverId: string; access: string; refresh: string };

/** Enrolls a new machine. */
export async function register(service: Running, name?: string): Promise<Machine> {
	const serverId = randomUUID();
	const answer = await redeem(service, await enrollmentCode(service), serverId, name);
	if (answer.status !== 200) throw new Error(`redeem failed: ${answer.status}`);
	return { serverId, access: answer.body.access_token, refresh: answer.body.refresh_token };
}

/** An opened WebSocket, or the status its upgrade was refused with. */
export type Opened = { socket: WebSocket; status?: undefined } | { socket?: undefined; status: number };

/** Opens a WebSocket to `path` offering `protocol` with `token` as bearer and any extra `headers`. */
export function open(
	service: Running,
	path: string,
	protocol: string | readonly string[],
	token: string | null,
	headers: Record<string, string> = {},
): Promise<Opened> {
	const url = `${service.gateway.replace("http:", "ws:")}${path}`;
	const auth = token === null ? {} : { authorization: `Bearer ${token}` };
	const offered: string | string[] = typeof protocol === "string" ? protocol : [...protocol];
	const socket = new WebSocket(url, offered, { headers: { ...auth, ...headers }, maxPayload: 64 * 1024 * 1024 });
	return new Promise((resolve, reject) => {
		socket.once("open", () => resolve({ socket }));
		socket.once("unexpected-response", (_request, response) => {
			resolve({ status: response.statusCode ?? 0 });
			response.resume();
			socket.terminate();
		});
		socket.once("error", reject);
	});
}

/** A synthetic agent's host socket: its control messages as they arrive. */
export type Host = {
	readonly socket: WebSocket;
	readonly controls: Record<string, any>[];
	/** The next control of `type` (one already received and not taken yet counts). */
	next(type: string): Promise<Record<string, any>>;
	closed: Promise<{ code: number; reason: string }>;
};

/** Connects machine `machine`'s host socket; rejects with the refusal status. */
export async function connectHost(
	service: Running,
	machine: Machine,
	options: { replace?: boolean; name?: string; token?: string; protocol?: string | readonly string[]; tickets?: boolean } = {},
): Promise<Host> {
	const query = new URLSearchParams({
		...(options.replace ? { replace: "1" } : {}),
		...(options.name ? { name: options.name } : {}),
		...(options.tickets ? { channel_tickets: "1" } : {}),
	});
	const path = `/v1/servers/${machine.serverId}/connect${query.size > 0 ? `?${query}` : ""}`;
	const opened = await open(service, path, options.protocol ?? "pi-server.host.v5", options.token ?? machine.access);
	if (opened.socket === undefined) throw Object.assign(new Error(`host refused: ${opened.status}`), { status: opened.status });
	return host(opened.socket);
}

function host(socket: WebSocket): Host {
	const controls: Record<string, any>[] = [];
	const taken = new Set<Record<string, any>>();
	const waiters: { type: string; resolve: (control: Record<string, any>) => void }[] = [];
	socket.on("message", (data: Buffer, binary) => {
		if (binary) return;
		const control = JSON.parse(data.toString("utf8"));
		controls.push(control);
		const waiter = waiters.findIndex((candidate) => candidate.type === control.type);
		if (waiter >= 0) {
			taken.add(control);
			waiters.splice(waiter, 1)[0]?.resolve(control);
		}
	});
	const closed = new Promise<{ code: number; reason: string }>((resolve) =>
		socket.on("close", (code, reason) => resolve({ code, reason: reason.toString() })),
	);
	return {
		socket,
		controls,
		closed,
		next: (type) => {
			const found = controls.find((control) => control.type === type && !taken.has(control));
			if (found !== undefined) {
				taken.add(found);
				return Promise.resolve(found);
			}
			return new Promise((resolve) => waiters.push({ type, resolve }));
		},
	};
}

/** Opens a client channel to machine `serverId` with the shared secret (or `token`). */
export function openClient(service: Running, serverId: string, token: string | null = service.secret): Promise<Opened> {
	return open(service, `/v1/servers/${serverId}/connect`, "pi-server.client.v2", token);
}

/** Opens the agent's channel socket for connection `id`. */
export function openChannel(service: Running, machine: Machine, id: string, token = machine.access): Promise<Opened> {
	return open(service, `/v1/servers/${machine.serverId}/channels/${id}`, "pi-server.channel.v1", token);
}

/** Opens the agent's channel socket for connection `id`, paired by the relay's single-use `ticket` instead of a bearer. */
export function openChannelWithTicket(service: Running, serverId: string, id: string, ticket: string): Promise<Opened> {
	return open(service, `/v1/servers/${serverId}/channels/${id}`, "pi-server.channel.v1", null, {
		"x-radius-channel-ticket": ticket,
	});
}

/** A client paired with its agent channel through `host`. */
export async function pair(service: Running, machine: Machine, host: Host): Promise<{ client: WebSocket; channel: WebSocket }> {
	const clientOpening = openClient(service, machine.serverId);
	const announced = await host.next("connection_open");
	const channel = await openChannel(service, machine, announced.connection_id);
	const client = await clientOpening;
	if (channel.socket === undefined || client.socket === undefined) throw new Error("pairing failed");
	return { client: client.socket, channel: channel.socket };
}

/** The next message of `socket`. */
export function nextMessage(socket: WebSocket): Promise<{ data: Buffer; binary: boolean }> {
	return new Promise((resolve) => socket.once("message", (data: Buffer, binary) => resolve({ data, binary })));
}

/** Resolves with `socket`'s close. */
export function closeOf(socket: WebSocket): Promise<{ code: number; reason: string }> {
	if (socket.readyState === WebSocket.CLOSED) return Promise.resolve({ code: -1, reason: "" });
	return new Promise((resolve) => socket.once("close", (code, reason) => resolve({ code, reason: reason.toString() })));
}
