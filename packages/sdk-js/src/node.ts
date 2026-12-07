import { Worker } from "node:worker_threads";
import { createInitializer } from "./client.js";
export * from "./api.js";

export const initialize = createInitializer((receive, failed) => {
    const worker = new Worker(new URL("./node-worker.js", import.meta.url), {
        execArgv: process.execArgv.filter((arg, i, args) =>
            arg !== "--input-type" && !arg.startsWith("--input-type=") && args[i - 1] !== "--input-type"),
    });
    worker.on("message", receive);
    worker.on("error", failed);
    worker.on("messageerror", failed);
    worker.on("exit", failed);
    return {
        send: (request, transfer) => worker.postMessage(request, transfer),
        terminate: async () => { await worker.terminate(); },
        busy: active => { if (active) worker.ref(); else worker.unref(); },
    };
});
