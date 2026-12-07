import { readFile } from "node:fs/promises";
import { parentPort } from "node:worker_threads";
import { serve } from "./worker.js";

const port = parentPort!;
void serve(() => readFile(new URL("../wasm/aevotum_sdk_wasm_bg.wasm", import.meta.url)),
    fn => { port.on("message", fn); }, (reply, transfer) => port.postMessage(reply, transfer));
