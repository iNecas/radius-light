// The `radius-light` executable: reads the startup environment (`RADIUS_LIGHT_GATEWAY`, `RADIUS_LIGHT_SECRET`,
// `RADIUS_LIGHT_STATE_DIR`), starts the service and stops it on SIGINT or SIGTERM. Exits 1 when startup fails or a
// storage failure stopped the service.

import { resolve } from "node:path";
import { startService } from "./service.ts";
import { ConfigError, GATEWAY_VARIABLE, readSharedConfig, SECRET_VARIABLE } from "./shared.ts";

const STATE_VARIABLE = "RADIUS_LIGHT_STATE_DIR";

/** Prints a timestamped line to stderr. */
function log(line: string): void {
	process.stderr.write(`${new Date().toISOString()} radius-light: ${line}\n`);
}

async function main(): Promise<number> {
	let config: ReturnType<typeof readSharedConfig>;
	try {
		config = readSharedConfig(process.env);
		if (config === undefined) throw new ConfigError(`${GATEWAY_VARIABLE} and ${SECRET_VARIABLE} are required`);
		if (!process.env[STATE_VARIABLE]) throw new ConfigError(`${STATE_VARIABLE} is required`);
	} catch (error) {
		log((error as Error).message);
		return 1;
	}
	const stateDir = resolve(process.env[STATE_VARIABLE]);
	let service: Awaited<ReturnType<typeof startService>>;
	try {
		service = await startService({ ...config, stateDir }, log);
	} catch (error) {
		log(`cannot start: ${(error as Error).message}`);
		return 1;
	}
	log(`listening on ${config.gateway.origin} (state ${stateDir})`);
	return new Promise((done) => {
		const stop = (signal: string) => {
			log(`stopping on ${signal}`);
			void service.stop().then(() => done(0));
		};
		process.once("SIGINT", stop);
		process.once("SIGTERM", stop);
		void service.failed.then(() => done(1));
	});
}

process.exitCode = await main();
// Pending timers or sockets must not keep a stopped service alive.
process.exit();
