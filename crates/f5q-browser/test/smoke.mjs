// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import init, { run_query, engine_version } from "../../../target/browser-dist/f5q_browser.js";

const wasm = await readFile(new URL("../../../target/browser-dist/f5q_browser_bg.wasm", import.meta.url));
await init({ module_or_path: wasm });

const sources = JSON.stringify([
    ["saved.conf", "ltm pool /Common/p1 {\n    monitor /Common/old_mon\n}\n"],
]);

assert.match(engine_version(), /^\d+\.\d+\.\d+/);
assert.equal(run_query('.ltm.pool[] | ."full-path"', sources, "raw", false).trim(), "/Common/p1");
assert.throws(() => run_query(".", "{}", "", false), /invalid sources JSON/);
assert.throws(
    () => run_query('.ltm.pool[] | .monitor = "/Common/new_mon"', sources, "", false),
    /read-only/,
);

console.log(engine_version());
