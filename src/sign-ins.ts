// p4's device sign-in attempts, as p4's existing Radius sign-in speaks RFC 8628: each attempt has an unguessable device
// code p4 polls with and a short user code the owner approves on the relay's page with the shared secret. Attempts live
// in memory only, so a restart forgets them; an approved one is redeemed once. What a redemption yields (the shared
// secret, see `api.ts`) is not kept here: an attempt holds no credential.

import { newCode, newToken } from "./store.ts";

/** How long an attempt can be approved and redeemed. */
export const SIGN_IN_SECONDS = 10 * 60;

/** What polling an attempt finds: approved (now redeemed), still pending, expired, or unknown (also: redeemed). */
export type Poll = "approved" | "pending" | "expired" | "unknown";

/** A started attempt: the device code p4 polls with and the user code it shows the owner. */
export type Started = { readonly deviceCode: string; readonly userCode: string };

/** The pending sign-in attempts of one service run. */
export class SignIns {
	readonly #byDevice = new Map<string, Attempt>();
	/** The same attempts by normalized user code. */
	readonly #byUser = new Map<string, Attempt>();

	/** Starts an attempt, dropping expired ones so abandoned attempts do not accumulate. */
	start(): Started {
		const now = Date.now();
		for (const attempt of this.#byDevice.values()) if (attempt.expiresAt <= now) this.#drop(attempt);
		let user: string;
		do user = newCode(USER_CODE_LENGTH);
		while (this.#byUser.has(user));
		const attempt: Attempt = { device: newToken("rld"), user, expiresAt: now + SIGN_IN_SECONDS * 1000, approved: false };
		this.#byDevice.set(attempt.device, attempt);
		this.#byUser.set(user, attempt);
		return { deviceCode: attempt.device, userCode: `${user.slice(0, 4)}-${user.slice(4)}` };
	}

	/** Approves the live attempt whose user code is `userCode` (case, spaces and dashes ignored); false when none is. */
	approve(userCode: string): boolean {
		const attempt = this.#byUser.get(userCode.toUpperCase().replace(/[\s-]/g, ""));
		if (attempt === undefined) return false;
		if (attempt.expiresAt <= Date.now()) {
			this.#drop(attempt);
			return false;
		}
		attempt.approved = true;
		return true;
	}

	/** Polls the attempt of `deviceCode`; an approved attempt is used up by the poll that finds it so. */
	redeem(deviceCode: string): Poll {
		const attempt = this.#byDevice.get(deviceCode);
		if (attempt === undefined) return "unknown";
		if (attempt.expiresAt <= Date.now()) {
			this.#drop(attempt);
			return "expired";
		}
		if (!attempt.approved) return "pending";
		this.#drop(attempt);
		return "approved";
	}

	#drop(attempt: Attempt): void {
		this.#byDevice.delete(attempt.device);
		this.#byUser.delete(attempt.user);
	}
}

/** User codes: 8 letters (about 40 random bits), shown as `XXXX-XXXX`. Guessing one gains nothing without the secret. */
const USER_CODE_LENGTH = 8;

type Attempt = { readonly device: string; readonly user: string; readonly expiresAt: number; approved: boolean };
