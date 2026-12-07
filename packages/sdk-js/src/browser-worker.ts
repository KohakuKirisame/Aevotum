import { serve } from "./worker.js";
import type { Request, Reply } from "./messages.js";

const scope = self as unknown as {
    onmessage: ((event: MessageEvent<Request>) => void) | null;
    postMessage(value: Reply, transfer: ArrayBuffer[]): void;
};
void serve(async () => {
    const response = await fetch(new URL("../wasm/aevotum_sdk_wasm_bg.wasm", import.meta.url), { redirect: "error" });
    if (!response.ok) throw new Error();
    return new Uint8Array(await response.arrayBuffer());
}, fn => { scope.onmessage = event => fn(event.data); }, (reply, transfer = []) => scope.postMessage(reply, transfer));
