// p4's sign-in attempts, as p4's existing Radius sign-in speaks RFC 8628 and OAuth's browser flow: a device attempt has
// an unguessable device code p4 polls with and a short user code the owner approves on the relay's page with the shared
// secret; a browser attempt is the authorize URL p4's browser flow opens (kept by an unguessable request handle its
// approval page carries) until the owner approves it with the secret, which mints a single-use authorization code
// bound to the request's redirect address and PKCE challenge. Attempts live in memory only, so a restart forgets
// them; an approved one is redeemed once. What a redemption yields (the shared secret, see `api.ts`) is not kept
// here: an attempt holds no credential.

import { createHash } from "node:crypto";
import { newCode, newToken } from "./store.ts";

/** How long an attempt can be approved and redeemed. */
export const SIGN_IN_SECONDS = 10 * 60;

/** What polling an attempt finds: approved (now redeemed), still pending, expired, or unknown (also: redeemed). */
export type Poll = "approved" | "pending" | "expired" | "unknown";

/** A started attempt: the device code p4 polls with and the user code it shows the owner. */
export type Started = { readonly deviceCode: string; readonly userCode: string };

/** An approved browser attempt: where its code takes the browser back, with the code and the state to return. */
export type Approved = { readonly redirect: string; readonly code: string; readonly state: string };

/** What exchanging an authorization code finds: granted (used up), expired, refused (wrong redirect or verifier), or unknown. */
export type Exchange = "granted" | "expired" | "refused" | "unknown";

/** The pending sign-in attempts of one service run. */
export class SignIns {
	readonly #byDevice = new Map<string, Attempt>();
	/** The same attempts by normalized user code. */
	readonly #byUser = new Map<string, Attempt>();
	/** Browser attempts by their approval page's request handle. */
	readonly #browsers = new Map<string, BrowserAttempt>();
	/** The approved browser attempts by their authorization code. */
	readonly #byCode = new Map<string, BrowserAttempt>();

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

	/** Starts a browser attempt for the authorize URL of `redirect` (its return address), PKCE `challenge` and `state`. */
	startBrowser(redirect: string, challenge: string, state: string): string {
		const now = Date.now();
		for (const attempt of this.#browsers.values()) if (attempt.expiresAt <= now) this.#dropBrowser(attempt);
		const attempt: BrowserAttempt = {
			request: newToken("rlq"),
			redirect,
			challenge,
			state,
			expiresAt: now + SIGN_IN_SECONDS * 1000,
		};
		this.#browsers.set(attempt.request, attempt);
		return attempt.request;
	}

	/** Whether browser attempt `request` is live and not approved yet. */
	pendingBrowser(request: string): boolean {
		const attempt = this.#browsers.get(request);
		return attempt !== undefined && attempt.expiresAt > Date.now() && attempt.code === undefined;
	}

	/** Approves browser attempt `request`: mints its authorization code (once); `undefined` when there is none live. */
	approveBrowser(request: string): Approved | undefined {
		const attempt = this.#browsers.get(request);
		if (attempt === undefined || attempt.expiresAt <= Date.now()) return undefined;
		attempt.code ??= newToken("rlc");
		this.#byCode.set(attempt.code, attempt);
		return { redirect: attempt.redirect, code: attempt.code, state: attempt.state };
	}

	/** Exchanges authorization `code` for `redirect` and PKCE `verifier`; a granted one is used up by this call. */
	exchange(code: string, redirect: string, verifier: string): Exchange {
		const attempt = this.#byCode.get(code);
		if (attempt === undefined) return "unknown";
		if (attempt.expiresAt <= Date.now()) {
			this.#dropBrowser(attempt);
			return "expired";
		}
		if (attempt.redirect !== redirect || challengeOf(verifier) !== attempt.challenge) return "refused";
		this.#dropBrowser(attempt);
		return "granted";
	}

	#drop(attempt: Attempt): void {
		this.#byDevice.delete(attempt.device);
		this.#byUser.delete(attempt.user);
	}

	#dropBrowser(attempt: BrowserAttempt): void {
		this.#browsers.delete(attempt.request);
		if (attempt.code !== undefined) this.#byCode.delete(attempt.code);
	}
}

/** User codes: 8 letters (about 40 random bits), shown as `XXXX-XXXX`. Guessing one gains nothing without the secret. */
const USER_CODE_LENGTH = 8;

type Attempt = { readonly device: string; readonly user: string; readonly expiresAt: number; approved: boolean };

/** A browser attempt: what the authorize URL asked for, kept until its code is exchanged or it expires. */
type BrowserAttempt = {
	readonly request: string;
	/** The return address the sign-in named: the code goes there and nowhere else. */
	readonly redirect: string;
	/** The PKCE S256 challenge the sign-in sent; the code is exchanged only with its verifier. */
	readonly challenge: string;
	readonly state: string;
	readonly expiresAt: number;
	code?: string;
};

/** The PKCE S256 challenge `verifier` proves: its SHA-256, base64url. */
function challengeOf(verifier: string): string {
	return createHash("sha256").update(verifier).digest("base64url");
}
