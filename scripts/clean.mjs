#!/usr/bin/env node
// Removes the project's scratch folder `.tmp/` (test state directories and experiments), nothing else.

import { rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const scratch = join(dirname(dirname(fileURLToPath(import.meta.url))), ".tmp");
rmSync(scratch, { recursive: true, force: true });
console.log(`removed ${scratch}`);
