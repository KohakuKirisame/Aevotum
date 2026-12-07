import { readFile } from "node:fs/promises";
import vm from "node:vm";
import * as root from "@aevotum/sdk";
import * as node from "@aevotum/sdk/node";
import { assert, names, compare, lifecycle } from "./cases.mjs";
const data = new URL("./data/",import.meta.url);
const m = JSON.parse(await readFile(new URL("matrix.json",data)));
const files = new Map(await Promise.all(names(m).map(async n=>[n,await readFile(new URL(n,data))])));
assert(root.initialize === node.initialize && Object.keys(root).sort().join() === "VerificationError,initialize,limits","Node exports");
let denied;
try { await readFile(process.argv[2]); } catch (e) { denied = e.code; }
assert(denied === "ERR_ACCESS_DENIED","development checkout must be inaccessible");
const api = await node.initialize();
try {
    const foreign = vm.runInNewContext("Uint8Array.from(bytes)",{bytes:files.get("spend")});
    assert((await api.inspectIntent(foreign)).exactFee === 1n,"cross-realm bytes");
} finally { api.close(); }
console.log(JSON.stringify({passed:true,runtime:process.version,checkoutRead:denied, ...await compare(m,files), ...await lifecycle(m,files)}));
