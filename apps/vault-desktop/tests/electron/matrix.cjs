"use strict";

const fs = require("node:fs");
const path = require("node:path");
const {spawnSync} = require("node:child_process");

const [runtime, probe, dir, phase, capture] = process.argv.slice(2);
if (!runtime || !probe || !dir || !["main","reopen","custody"].includes(phase) ||
    (capture !== undefined && capture !== "--capture") || process.argv.length > 7) {
    throw Error("Usage: node tests/electron/matrix.cjs ELECTRON RUST_SERVICE_PROBE FIXTURE_DIR main|reopen|custody [--capture]");
}
const outputs = phase === "main" ? ["main.json","unprivileged.json"] :
    [phase === "reopen" ? "book-restart.json" : "webview.json"];
for (const name of outputs) {
    if (fs.existsSync(path.join(dir,name))) throw Error("Use a fresh matrix output for " + name);
}
const args = [path.join(__dirname,"matrix-app"),path.resolve(probe),path.resolve(dir),phase];
if (capture) args.push(capture);
const run = spawnSync(path.resolve(runtime),args,{stdio:"inherit",windowsHide:true,timeout:phase==="reopen"?90000:240000});
if (run.error) throw run.error;
if (run.status !== 0) throw Error("Electron matrix failed with status "+run.status);
for (const name of outputs) {
    const record = JSON.parse(fs.readFileSync(path.join(dir,name)));
    if (!record.passed) throw Error("Failed "+name+": "+JSON.stringify(record));
}
