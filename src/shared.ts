// The radius-light contract: the fixed local identity and the validation of the shared configuration
// (`RADIUS_LIGHT_GATEWAY`, `RADIUS_LIGHT_SECRET`). Side-effect free and without imports, so anything can import it
// without starting or pulling in the service.

/** The one organization every radius-light installation reports (installations differ by gateway and secret). */
export const ORGANIZATION_ID = "radius-light";

/** The organization's name, as p4 shows it (its lists require one). */
export const ORGANIZATION_NAME = "radius-light";

/** The one owner principal: in enrollment responses, p4's `/v1/context` and every client channel announced to an agent. */
export const OWNER_PRINCIPAL = {
	kind: "user",
	id: "radius-light-owner",
	organization_id: ORGANIZATION_ID,
} as const;

/** The environment variable naming the gateway, a loopback HTTP origin. */
export const GATEWAY_VARIABLE = "RADIUS_LIGHT_GATEWAY";

/** The environment variable holding the shared secret of management requests and client channels. */
export const SECRET_VARIABLE = "RADIUS_LIGHT_SECRET";

/** A validated gateway: its origin as clients reach it, and where the service listens. */
export type Gateway = {
	/** The normalized origin without a trailing slash, such as `http://127.0.0.1:8787`. */
	readonly origin: string;
	/** The host as written in the origin: `localhost`, a 127.0.0.0/8 address, or `[::1]`. */
	readonly host: string;
	readonly port: number;
	/** The addresses to listen on: both loopback addresses for `localhost`, else the literal address. */
	readonly addresses: readonly string[];
};

/** The shared configuration, validated. */
export type SharedConfig = { readonly gateway: Gateway; readonly secret: string };

/** A configuration value that is missing or invalid; the message never contains the secret. */
export class ConfigError extends Error {
	override name = "ConfigError";
}

/**
 * Reads the shared configuration from `env`: `undefined` when both variables are absent, the validated configuration
 * when both are present; throws `ConfigError` when only one is present or a value is invalid.
 */
export function readSharedConfig(env: Readonly<Record<string, string | undefined>>): SharedConfig | undefined {
	const gateway = env[GATEWAY_VARIABLE];
	const secret = env[SECRET_VARIABLE];
	if (gateway === undefined && secret === undefined) return undefined;
	if (gateway === undefined) throw new ConfigError(`${GATEWAY_VARIABLE} is required when ${SECRET_VARIABLE} is set`);
	if (secret === undefined) throw new ConfigError(`${SECRET_VARIABLE} is required when ${GATEWAY_VARIABLE} is set`);
	return { gateway: parseGateway(gateway), secret: parseSecret(secret) };
}

/**
 * Validates a gateway: an `http://` origin whose host is `localhost`, an IPv4 address in 127.0.0.0/8 or `[::1]`, with
 * a nonzero port, no credentials, query or fragment, and no path but an optional `/`.
 */
export function parseGateway(text: string): Gateway {
	const invalid = (why: string) => new ConfigError(`${GATEWAY_VARIABLE} ${JSON.stringify(text)} is invalid: ${why}`);
	let url: URL;
	try {
		url = new URL(text);
	} catch {
		throw invalid("not a URL");
	}
	if (url.protocol !== "http:") throw invalid("only http:// origins are supported");
	if (url.username !== "" || url.password !== "") throw invalid("credentials are not allowed");
	// The parsed URL drops an empty `?` or `#`, so the raw text is checked for them.
	if (text.includes("?") || text.includes("#")) throw invalid("a query or fragment is not allowed");
	const rest = text.slice(text.indexOf("//") + 2);
	const slash = rest.indexOf("/");
	if (slash >= 0 && rest.slice(slash) !== "/") throw invalid("a path is not allowed");
	const port = url.port === "" ? 80 : Number(url.port);
	if (port === 0) throw invalid("the port must not be 0");
	const host = url.hostname;
	let addresses: string[];
	if (host === "localhost") addresses = ["127.0.0.1", "::1"];
	else if (host === "[::1]") addresses = ["::1"];
	else if (loopbackIPv4(host)) addresses = [host];
	else throw invalid("the host must be localhost, an address in 127.0.0.0/8 or [::1]");
	return { origin: url.origin, host, port, addresses };
}

/** Validates the shared secret: any nonempty value. */
export function parseSecret(text: string): string {
	if (text === "") throw new ConfigError(`${SECRET_VARIABLE} must not be empty`);
	return text;
}

/** Whether `host` (as the URL parser normalized it) is a dotted IPv4 address in 127.0.0.0/8. */
function loopbackIPv4(host: string): boolean {
	const parts = host.split(".");
	return parts.length === 4 && parts[0] === "127" && parts.every((part) => /^(0|[1-9][0-9]{0,2})$/.test(part) && Number(part) <= 255);
}
