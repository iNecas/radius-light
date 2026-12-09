// The machine registry and its persistence: registrations, names, credential hashes, enrollment codes and removed
// machine IDs, kept as one versioned JSON snapshot (`state.json`) that every mutation replaces atomically before it
// returns. A mutation works on a copy and swaps it in only once written, so memory never holds uncommitted credentials
// or revocations. Bearer tokens and codes are stored as SHA-256 hashes only. Writes are synchronous: the event loop
// serializes mutations, and the snapshot is small.

import { createHash, randomBytes } from "node:crypto";
import { chmodSync, closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeSync } from "node:fs";
import { join } from "node:path";

/** A registered machine as listed. */
export type Machine = { readonly serverId: string; readonly name?: string; readonly lastSeenAt: string };

/** Credentials issued by an enrollment. */
export type Enrolled = { readonly accessToken: string; readonly refreshToken: string };

/** The result of redeeming an enrollment code. */
export type Redemption =
	| { readonly kind: "enrolled"; readonly credentials: Enrolled }
	| { readonly kind: "invalid-grant" }
	| { readonly kind: "claimed" };

/** The state directory holds a snapshot this version cannot use; startup must fail rather than reset it. */
export class StateError extends Error {
	override name = "StateError";
}

/** Writing the snapshot failed: the service must stop instead of serving state it could not commit. */
export class StorageError extends Error {
	override name = "StorageError";
}

/** Lifetime of an access token. */
export const ACCESS_TOKEN_SECONDS = 24 * 60 * 60;

/** Lifetime of an enrollment code. */
export const CODE_SECONDS = 10 * 60;

/** Whether `text` is a machine ID: a lowercase UUIDv4. */
export function isServerId(text: string): boolean {
	return /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(text);
}

/** Whether `text` is a valid machine name: 1 to 100 characters. */
export function isMachineName(text: string): boolean {
	const length = [...text].length;
	return length >= 1 && length <= 100;
}

/** The snapshot format version this service reads and writes. */
const VERSION = 1;

type Snapshot = {
	version: typeof VERSION;
	machines: Record<string, MachineRecord>;
	codes: CodeRecord[];
	/** Removed machine IDs: an ordinary code never registers them again. */
	removed: string[];
};

type MachineRecord = {
	name?: string;
	lastSeenAt: string;
	/** The machine's refresh token, stable until removal. */
	refreshHash: string;
	/** Access tokens not expired yet, each with its own expiry (milliseconds since the epoch). */
	access: { hash: string; expiresAt: number }[];
};

type CodeRecord = { hash: string; expiresAt: number; name?: string };

/** The registry of one state directory. */
export class Store {
	readonly #file: string;
	readonly #now: () => number;
	#snapshot: Snapshot;
	/** Access token hash to its machine and expiry, rebuilt with every committed snapshot. */
	#access = new Map<string, { serverId: string; expiresAt: number }>();
	#refresh = new Map<string, string>();

	/** Opens the registry in `stateDir`: created when missing, validated when present (invalid throws `StateError`). */
	static open(stateDir: string, now: () => number = Date.now): Store {
		mkdirSync(stateDir, { recursive: true, mode: 0o700 });
		chmodSync(stateDir, 0o700);
		const file = join(stateDir, "state.json");
		let text: string | undefined;
		try {
			text = readFileSync(file, "utf8");
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
		}
		const store = new Store(file, now, text === undefined ? emptySnapshot() : parseSnapshot(text));
		if (text === undefined) store.#write(store.#snapshot);
		else chmodSync(file, 0o600);
		return store;
	}

	private constructor(file: string, now: () => number, snapshot: Snapshot) {
		this.#file = file;
		this.#now = now;
		this.#snapshot = snapshot;
		this.#index();
	}

	/** The registered machines. */
	machines(): Machine[] {
		return Object.entries(this.#snapshot.machines).map(([serverId, record]) => ({
			serverId,
			...(record.name === undefined ? {} : { name: record.name }),
			lastSeenAt: record.lastSeenAt,
		}));
	}

	/** Whether machine `serverId` is registered. */
	has(serverId: string): boolean {
		return Object.hasOwn(this.#snapshot.machines, serverId);
	}

	/** The machine an unexpired access token belongs to; `undefined` for any other token. */
	machineOfAccess(token: string): string | undefined {
		const entry = this.#access.get(hash(token));
		return entry !== undefined && entry.expiresAt > this.#now() ? entry.serverId : undefined;
	}

	/** Issues a single-use enrollment code with an optional name hint. */
	issueCode(name: string | undefined): { code: string; expiresAt: number } {
		const code = newCode(20);
		const expiresAt = this.#now() + CODE_SECONDS * 1000;
		this.#mutate((next) => {
			next.codes.push({ hash: hash(code), expiresAt, ...(name === undefined ? {} : { name }) });
		});
		return { code, expiresAt };
	}

	/**
	 * Redeems `code` for the new machine `serverId`: an unknown, used or expired code is an invalid grant; a registered
	 * or removed ID is claimed and leaves the code usable.
	 */
	redeem(code: string, serverId: string, name: string | undefined): Redemption {
		const codeHash = hash(code);
		const now = this.#now();
		const record = this.#snapshot.codes.find((entry) => entry.hash === codeHash && entry.expiresAt > now);
		if (record === undefined) return { kind: "invalid-grant" };
		if (this.has(serverId) || this.#snapshot.removed.includes(serverId)) return { kind: "claimed" };
		const accessToken = newToken("rla");
		const refreshToken = newToken("rlr");
		const machineName = name ?? record.name;
		this.#mutate((next) => {
			next.codes = next.codes.filter((entry) => entry.hash !== codeHash);
			next.machines[serverId] = {
				...(machineName === undefined ? {} : { name: machineName }),
				lastSeenAt: new Date(now).toISOString(),
				refreshHash: hash(refreshToken),
				access: [{ hash: hash(accessToken), expiresAt: now + ACCESS_TOKEN_SECONDS * 1000 }],
			};
		});
		return { kind: "enrolled", credentials: { accessToken, refreshToken } };
	}

	/** A new access token for the machine of `refreshToken`; `undefined` when it is not a current refresh token. */
	refresh(refreshToken: string): string | undefined {
		const serverId = this.#refresh.get(hash(refreshToken));
		if (serverId === undefined) return undefined;
		const accessToken = newToken("rla");
		const expiresAt = this.#now() + ACCESS_TOKEN_SECONDS * 1000;
		this.#mutate((next) => {
			next.machines[serverId]?.access.push({ hash: hash(accessToken), expiresAt });
		});
		return accessToken;
	}

	/** Records a host connection or disconnection of `serverId` now, with the name it gave (absent: unchanged). */
	seen(serverId: string, name: string | undefined): void {
		if (!this.has(serverId)) return;
		const lastSeenAt = new Date(this.#now()).toISOString();
		this.#mutate((next) => {
			const record = next.machines[serverId];
			if (record === undefined) return;
			record.lastSeenAt = lastSeenAt;
			if (name !== undefined) record.name = name;
		});
	}

	/** Removes machine `serverId`, revoking its tokens and keeping its ID from reuse; false when it is not registered. */
	remove(serverId: string): boolean {
		if (!this.has(serverId)) return false;
		this.#mutate((next) => {
			delete next.machines[serverId];
			next.removed.push(serverId);
		});
		return true;
	}

	/** Applies `change` to a copy without expired records, writes it, then makes it current. */
	#mutate(change: (next: Snapshot) => void): void {
		const next = structuredClone(this.#snapshot);
		const now = this.#now();
		next.codes = next.codes.filter((entry) => entry.expiresAt > now);
		for (const record of Object.values(next.machines))
			record.access = record.access.filter((entry) => entry.expiresAt > now);
		change(next);
		try {
			this.#write(next);
		} catch (error) {
			// Node's file errors name paths and codes only, never the snapshot's content.
			throw new StorageError(`writing state.json failed: ${(error as Error).message}`);
		}
		this.#snapshot = next;
		this.#index();
	}

	/** Atomically replaces the snapshot file with `snapshot`: a synced temporary file renamed over it. */
	#write(snapshot: Snapshot): void {
		const temporary = `${this.#file}.tmp`;
		const descriptor = openSync(temporary, "w", 0o600);
		try {
			writeSync(descriptor, `${JSON.stringify(snapshot, null, "\t")}\n`);
			fsyncSync(descriptor);
		} finally {
			closeSync(descriptor);
		}
		renameSync(temporary, this.#file);
		syncDirectory(join(this.#file, ".."));
	}

	#index(): void {
		this.#access = new Map();
		this.#refresh = new Map();
		for (const [serverId, record] of Object.entries(this.#snapshot.machines)) {
			this.#refresh.set(record.refreshHash, serverId);
			for (const entry of record.access) this.#access.set(entry.hash, { serverId, expiresAt: entry.expiresAt });
		}
	}
}

function emptySnapshot(): Snapshot {
	return { version: VERSION, machines: {}, codes: [], removed: [] };
}

/** `text` as a snapshot; anything else (not JSON, another version, a wrong shape) throws `StateError`. */
function parseSnapshot(text: string): Snapshot {
	let value: unknown;
	try {
		value = JSON.parse(text);
	} catch {
		throw new StateError("state.json is not valid JSON");
	}
	if (!isRecord(value)) throw new StateError("state.json is not a snapshot object");
	if (value.version !== VERSION)
		throw new StateError(`state.json has the unsupported snapshot version ${JSON.stringify(value.version)}`);
	const wrong = (what: string) => new StateError(`state.json is corrupt: ${what}`);
	const { machines, codes, removed } = value;
	if (!isRecord(machines)) throw wrong("machines");
	for (const [serverId, record] of Object.entries(machines)) {
		if (!isServerId(serverId) || !isRecord(record)) throw wrong(`machine ${serverId}`);
		if (record.name !== undefined && !(typeof record.name === "string" && isMachineName(record.name)))
			throw wrong(`name of machine ${serverId}`);
		if (typeof record.lastSeenAt !== "string" || Number.isNaN(Date.parse(record.lastSeenAt)))
			throw wrong(`lastSeenAt of machine ${serverId}`);
		if (!isHash(record.refreshHash)) throw wrong(`refresh token of machine ${serverId}`);
		if (!Array.isArray(record.access) || !record.access.every(isExpiringHash))
			throw wrong(`access tokens of machine ${serverId}`);
	}
	if (!Array.isArray(codes) || !codes.every((code) => isExpiringHash(code) && validHint(code))) throw wrong("codes");
	if (!Array.isArray(removed) || !removed.every((id) => typeof id === "string" && isServerId(id)))
		throw wrong("removed machines");
	// Checked field by field above.
	return value as Snapshot;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isHash(value: unknown): boolean {
	return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

function isExpiringHash(value: unknown): boolean {
	return isRecord(value) && isHash(value.hash) && Number.isSafeInteger(value.expiresAt);
}

function validHint(code: Record<string, unknown>): boolean {
	return code.name === undefined || (typeof code.name === "string" && isMachineName(code.name));
}

function hash(secret: string): string {
	return createHash("sha256").update(secret).digest("hex");
}

/** An unguessable bearer token: `prefix`, `_`, and 256 random bits. */
export function newToken(prefix: string): string {
	return `${prefix}_${randomBytes(32).toString("base64url")}`;
}

/** Letters of enrollment codes: no 0/O and 1/I/L, so a code read aloud or copied by hand survives. */
const CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";

/** A random code of `length` letters of `CODE_ALPHABET` (about 4.95 bits each; enrollment codes take 20). */
export function newCode(length: number): string {
	let code = "";
	// Rejection sampling keeps every letter equally likely.
	while (code.length < length) {
		for (const byte of randomBytes(32)) {
			if (byte < 248 && code.length < length) code += CODE_ALPHABET[byte % CODE_ALPHABET.length];
		}
	}
	return code;
}

/** Makes a rename in `directory` durable; a no-op where directories cannot be synced (Windows). */
function syncDirectory(directory: string): void {
	if (process.platform === "win32") return;
	const descriptor = openSync(directory, "r");
	try {
		fsyncSync(descriptor);
	} finally {
		closeSync(descriptor);
	}
}
