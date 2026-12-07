import { createInitializer } from "./client.js";
export * from "./api.js";

export const initialize = createInitializer((receive, failed) => {
    const worker = new Worker(new URL("./browser-worker.js", import.meta.url), { type: "module", name: "aevotum-verifier" });
    worker.onmessage = event => receive(event.data);
    worker.onerror = worker.onmessageerror = failed;
    return {
        send: (request, transfer) => worker.postMessage(request, transfer),
        terminate: () => worker.terminate(),
    };
});
