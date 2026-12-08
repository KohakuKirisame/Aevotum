"use strict";

// Run the actual Electron executable twice with a fresh profile and a real Rust service.
const {spawnSync} = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const [runtime, executable, directory] = process.argv.slice(2);
if (!runtime || !executable || !directory || process.argv.length !== 5) {
    throw Error("Usage: node tests/electron/smoke.cjs ELECTRON RUST_SERVICE NEW_OUTPUT_DIRECTORY");
}
const out = path.resolve(directory);
fs.mkdirSync(path.dirname(out), {recursive: true});
fs.mkdirSync(out, {mode: 0o700});
for (const stage of ["save", "reopen"]) {
    const run = spawnSync(path.resolve(runtime), [__dirname, path.resolve(executable), out, stage], {
        stdio: "inherit", timeout: 90000, windowsHide: true,
    });
    if (run.error) throw run.error;
    if (run.status !== 0) throw Error("Electron " + stage + " process failed with status " + run.status);
    const record = JSON.parse(fs.readFileSync(path.join(out, stage + ".json")));
    if (!record.passed) throw Error("Incomplete Electron " + stage + " probe");
}
