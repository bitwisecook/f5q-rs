// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

const assert = require("node:assert/strict");
const { run_query, engine_version } = require("../../../target/browser-smoke/f5q_browser.js");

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
