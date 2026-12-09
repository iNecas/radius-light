// The service: owns the state directory, opens the registry, listens on the gateway's loopback addresses only, and
// routes requests to the API and upgrades to the relay. A storage failure stops it, disconnecting everyone, rather than
// serving uncommitted state.

import { createHash, timingSafeEqual } from "node:crypto";
import { mkdirSync } from "node:fs";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { Duplex } from "node:stream";
import { type ApiContext, handleRequest } from "./api.ts";
import { type Ownership, ownStateDir } from "./lock.ts";
import { bearer, Relay } from "./relay.ts";
import type { Gateway } from "./shared.ts";
import { SignIns } from "./sign-ins.ts";
import { StorageError, Store } from "./store.ts";

/** The service's configuration, validated. */
export type ServiceConfig = { readonly gateway: Gateway; readonly secret: string; readonly stateDir: string };

/** Starts the service; rejects when the state directory is owned, invalid or unwritable, or a listener fails. */
export async function startService(config: ServiceConfig, log: (line: string) => void): Promise<Service> {
	mkdirSync(config.stateDir, { recursive: true, mode: 0o700 });
	const ownership = ownStateDir(config.stateDir);
	try {
		const service = new Service(config, Store.open(config.stateDir), ownership, log);
		await service.listen(config.gateway);
		return service;
	} catch (error) {
		ownership.release();
		throw error;
	}
}

/** A running service. */
export class Service {
	/** Resolves with the storage failure that stopped the service, if one does. */
	readonly failed: Promise<Error>;
	readonly #ownership: Ownership;
	readonly #log: (line: string) => void;
	readonly #relay: Relay;
	readonly #api: ApiContext;
	#servers: Server[] = [];
	#stopping: Promise<void> | undefined;
	#reportFailure: (error: Error) => void = () => {};

	constructor(config: ServiceConfig, store: Store, ownership: Ownership, log: (line: string) => void) {
		this.#ownership = ownership;
		this.#log = log;
		this.failed = new Promise((resolve) => (this.#reportFailure = resolve));
		const secret = digest(config.secret);
		const isSecret = (candidate: string) => timingSafeEqual(digest(candidate), secret);
		const authorized = (request: IncomingMessage) => {
			const token = bearer(request);
			return token !== undefined && isSecret(token);
		};
		this.#relay = new Relay({ store, authorized, log, fail: (error) => this.#fail(error) });
		this.#api = {
			store,
			relay: this.#relay,
			signIns: new SignIns(),
			gateway: config.gateway.origin,
			secret: config.secret,
			isSecret,
			authorized,
		};
	}

	/** Listens on every address of `gateway`; `::1` of `localhost` is skipped where IPv6 is unavailable. */
	async listen(gateway: Gateway): Promise<void> {
		for (const address of gateway.addresses) {
			const server = createServer((request, response) => {
				handleRequest(request, response, this.#api).catch((error: unknown) => this.#failed(error, "request"));
			});
			server.on("upgrade", (request: IncomingMessage, socket: Duplex, head: Buffer) => {
				try {
					this.#relay.upgrade(request, socket, head);
				} catch (error) {
					socket.destroy();
					this.#failed(error, "upgrade");
				}
			});
			try {
				await new Promise<void>((resolve, reject) => {
					server.once("error", reject);
					server.listen({ host: address, port: gateway.port, ipv6Only: address === "::1", exclusive: true }, () => {
						server.off("error", reject);
						resolve();
					});
				});
			} catch (error) {
				const code = (error as NodeJS.ErrnoException).code;
				const optional = gateway.host === "localhost" && address === "::1";
				if (optional && (code === "EADDRNOTAVAIL" || code === "EAFNOSUPPORT")) {
					this.#log(`IPv6 loopback unavailable (${code}); listening on 127.0.0.1 only`);
					continue;
				}
				for (const open of this.#servers) open.close();
				throw error;
			}
			this.#servers.push(server);
		}
	}

	/** Stops listening, closes every connection and gives up the state directory. */
	stop(): Promise<void> {
		this.#stopping ??= (async () => {
			for (const server of this.#servers) {
				server.close();
				server.closeAllConnections();
			}
			await this.#relay.close();
			this.#ownership.release();
		})();
		return this.#stopping;
	}

	/** Handles a failed request or upgrade: a storage failure stops the service, anything else is logged. */
	#failed(error: unknown, what: string): void {
		if (error instanceof StorageError) this.#fail(error);
		else this.#log(`${what} failed: ${(error as Error).message}`);
	}

	/** Stops the service after a storage failure. */
	#fail(error: unknown): void {
		if (this.#stopping !== undefined) return;
		this.#log(`stopping: ${(error as Error).message}`);
		void this.stop().then(() => this.#reportFailure(error as Error));
	}
}

function digest(text: string): Buffer {
	return createHash("sha256").update(text).digest();
}
