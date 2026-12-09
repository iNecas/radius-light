// Ownership of a state directory: one service process at a time, whatever port it listens on. The lock is an
// exclusive SQLite lock on `owner.lock` (node:sqlite, built in): the operating system holds it for the process and
// releases it when the process ends, a crash included, so a stale lock cannot outlive its owner and no stale-lock
// detection is needed. The file holds no data; the registry is the JSON snapshot (`store.ts`).

import { chmodSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

/** The held ownership of a state directory; `release` gives it up. */
export type Ownership = { release(): void };

/** The state directory is owned by another running process. */
export class OwnedElsewhereError extends Error {
	override name = "OwnedElsewhereError";
}

/** SQLite's result code for a lock held by another connection. */
const SQLITE_BUSY = 5;

/** Takes ownership of `stateDir`; throws `OwnedElsewhereError` when another process holds it. */
export function ownStateDir(stateDir: string): Ownership {
	const path = join(stateDir, "owner.lock");
	// timeout 0: a held lock fails at once instead of waiting for its owner.
	const database = new DatabaseSync(path, { timeout: 0 });
	try {
		chmodSync(path, 0o600);
		database.exec("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;");
	} catch (error) {
		database.close();
		if ((error as { errcode?: number }).errcode === SQLITE_BUSY)
			throw new OwnedElsewhereError(`the state directory ${stateDir} is used by another radius-light process`);
		throw error;
	}
	return { release: () => database.close() };
}
