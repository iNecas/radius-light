// The shared configuration contract: gateway and secret validation, absent versus partial configuration.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ConfigError, parseGateway, readSharedConfig } from "../src/shared.ts";

describe("parseGateway", () => {
	it("accepts loopback HTTP origins and says where to listen", () => {
		assert.deepEqual(parseGateway("http://localhost:8787"), {
			origin: "http://localhost:8787",
			host: "localhost",
			port: 8787,
			addresses: ["127.0.0.1", "::1"],
		});
		assert.deepEqual(parseGateway("http://127.1.2.3:9/").addresses, ["127.1.2.3"]);
		assert.deepEqual(parseGateway("http://[::1]:9").addresses, ["::1"]);
		assert.equal(parseGateway("http://[::1]:9/").origin, "http://[::1]:9");
	});

	it("refuses anything else", () => {
		for (const gateway of [
			"https://localhost:8787",
			"http://example.com:8787",
			"http://0.0.0.0:8787",
			"http://[::]:8787",
			"http://128.0.0.1:8787",
			"http://localhost.example:8787",
			"http://user:pass@localhost:8787",
			"http://localhost:8787/path",
			"http://localhost:8787?",
			"http://localhost:8787/#x",
			"http://localhost:0",
			"localhost:8787",
		])
			assert.throws(() => parseGateway(gateway), ConfigError, gateway);
	});
});

describe("readSharedConfig", () => {
	it("is absent without both variables and fails with only one", () => {
		assert.equal(readSharedConfig({}), undefined);
		assert.throws(() => readSharedConfig({ RADIUS_LIGHT_GATEWAY: "http://localhost:1" }), ConfigError);
		assert.throws(() => readSharedConfig({ RADIUS_LIGHT_SECRET: "s" }), ConfigError);
		assert.throws(() => readSharedConfig({ RADIUS_LIGHT_GATEWAY: "http://localhost:1", RADIUS_LIGHT_SECRET: "" }), ConfigError);
		assert.equal(readSharedConfig({ RADIUS_LIGHT_GATEWAY: "http://localhost:1", RADIUS_LIGHT_SECRET: "s" })?.secret, "s");
	});

	it("never puts the secret in an error", () => {
		const error = (() => {
			try {
				readSharedConfig({ RADIUS_LIGHT_GATEWAY: "http://example.com:1", RADIUS_LIGHT_SECRET: "top-secret" });
			} catch (caught) {
				return caught as Error;
			}
		})();
		assert.ok(error !== undefined && !error.message.includes("top-secret"));
	});
});
