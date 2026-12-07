import { readFile, writeFile } from "node:fs/promises";
import vm from "node:vm";
import { loadVerifier } from "./pkg/loader.mjs";
import { fixtureNames, runMatrix } from "./matrix.mjs";

const data = new URL("./data/", import.meta.url);
const m = JSON.parse(await readFile(new URL("matrix.json", data)));
const bytes = await readFile(new URL("./pkg/aevotum_sdk_wasm_bg.wasm", import.meta.url));
const files = new Map(await Promise.all(fixtureNames(m).map(async name => [name, await readFile(new URL(name, data))])));
const result = await runMatrix(bytes, m, files);
const api = await loadVerifier(bytes);
const foreign = vm.runInNewContext("Uint8Array.from(bytes)", { bytes: files.get("spend") });
for (const input of [foreign, files.get("spend")]) {
    if (api.inspectIntent(input).exactFee !== 1n) throw new Error("cross-realm / Node Buffer");
}
await writeFile(process.argv[2], JSON.stringify({ runtime: process.version, ...result }, null, 2) + "\n");
