// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import init, { run_query, engine_version, PinnedInventory } from "../../../target/browser-dist/f5q_browser.js";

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

const captureFiles = process.argv.slice(2);
const documents = captureFiles.length
    ? await Promise.all(captureFiles.map(file => readFile(file, "utf8")))
    : JSON.parse(await readFile(new URL("fixtures/projected-inventory.json", import.meta.url), "utf8"))
        .map(capture => JSON.stringify(capture));
const inventory = PinnedInventory.fromDocuments("edge", documents);
const search = inventory.search(JSON.stringify({
    kind: "ltm/pool", criteria: [{ type: "name", text: "/Common/" }],
}));
const also = inventory.search(JSON.stringify({
    criteria: [
        { type: "name", text: "frnt", max_edits: 1 },
        { type: "field", field: "default-pool", test: {
            match: "equals", value: { type: "text", value: "/Common/back" },
        } },
        ...(captureFiles.length ? [] : [
            { type: "address", ip: "192.0.2.1", route_domain: { mode: "exact", id: 42 } },
        ]),
    ],
    fields: [],
}));
const selected = also.page(2);
assert.deepEqual(JSON.parse(selected.document()).map(row => [row.key.name, row.fields]),
    [["/Common/front", {}]]);
selected.free();
const query = '.ltm.virtual["/Common/front"] | refs(.)';
assert.equal(inventory.query(query, "raw").trim(), "/Common/back");
assert.equal(inventory.query('.ltm.virtual["/Common/pending"] | refs(.) | length', "raw").trim(), "0");
assert.throws(() => inventory.query('.ltm.pool[] | .description = "changed"', ""), /read-only/);
assert.equal(inventory.query(query, "raw").trim(), "/Common/back");
assert.throws(() => PinnedInventory.fromDocuments("edge", [documents[0], documents[0]]),
    /bigip.inventory.duplicate/);
assert.ok(search.sharesRevision(also));
assert.equal(search.hasCoverage, false);
const first = search.page(1);
assert.deepEqual(JSON.parse(first.document()).map(row => [row.key.name, row.revision]),
    [["/Common/back", "9007199254740993"]]);
const cursor = first.next();
assert.throws(() => also.continuePage(1, cursor), /bigip.inventory.continuation/);
inventory.free();
first.free();
const second = search.continuePage(1, cursor);
assert.deepEqual(JSON.parse(second.document()).map(row => [row.key.name, row.fields.description.state]),
    [["/Common/later", "unread"]]);
assert.equal(second.next(), undefined);
second.free();
cursor.free();
search.free();
also.free();

console.log(engine_version());
