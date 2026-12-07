# Aevotum TypeScript SDK

`@aevotum/sdk` verifies canonical intents, ML-DSA-65 and SLH-DSA-SHA2-192s signatures, and local-replay-v1 evidence in a dedicated worker. Node.js and the browser use the same Rust WebAssembly verifier and VerificationReport v1. The installed package has zero npm runtime dependencies.

## Build and install

Start in an Aevotum checkout with Python 3.11+, Node.js 24, npm and a native linker. Install the pinned tools, then build a local preview tarball.

```sh
python3 scripts/bootstrap.py
python3 scripts/dev.py rustup target add wasm32-unknown-unknown
python3 scripts/dev.py cargo install --locked --version 0.2.130 wasm-bindgen-cli --root .tools/wasm-bindgen
python3 scripts/pack_sdk.py --output .local/sdk-pack
```

The output includes the tarball and a file inventory with the tarball and WASM SHA-256 digests in `package-manifest.json`. From another project, install the tarball directly. The preview uses a local package name. CI also provides the tarball in the **verify-only-js-sdk** artifact.

```sh
npm install --offline /absolute/path/to/aevotum-sdk-0.1.0-dev.tgz
```

With the same build tools, `npm pack` in the checkout’s `packages/sdk-js/` directory also prepares the complete package. In a source checkout run the full consumer check with `python3 scripts/check_js_sdk.py --output .local/js-gate --browser /path/to/chrome`. It regenerates native answers, installs the tarball outside the workspace and runs TypeScript, Node and Chromium against the installed files.

## Node.js

```js
import { readFile } from "node:fs/promises";
import { initialize } from "@aevotum/sdk/node";

const verifier = await initialize();
try {
    const { intentId, exactFee } = await verifier.inspectIntent(await readFile("spend.cbor"));
    console.log(Buffer.from(intentId).toString("hex"), exactFee);
} finally {
    verifier.close();
}
```

The Node ESM entry resolves its worker, bindings and WASM relative to the installed package. The package root also selects this entry in Node. The included executable example takes a canonical request path as its argument.

```sh
node node_modules/@aevotum/sdk/examples/inspect.mjs spend.cbor
```

## Browser

Serve the installed package from your origin, keeping its `dist/` and `wasm/` directories together. Import `@aevotum/sdk/browser` with a bundler that preserves module-worker and WASM URLs, or import `./node_modules/@aevotum/sdk/dist/browser.js` from an application ES module. Initialize the verifier explicitly. The worker loads its packaged assets over the same static origin. Verification consumes the byte arrays you supply.

For a runnable file picker, serve the consumer directory locally and open the installed example.

```sh
python3 -m http.server 8000 --bind 127.0.0.1
# Open http://127.0.0.1:8000/node_modules/@aevotum/sdk/examples/browser.html
```

## Verification API

| Method | Input | Result |
| --- | --- | --- |
| `inspectIntent(bytes, options?)` | Canonical intent in a `Uint8Array`, up to 131,072 bytes | Owned canonical bytes, intent ID, diagnostic JSON and bigint `validFromHeight`, `expiresAtHeight`, `exactFee`. |
| `verifySignature(input, options?)` | `{ suite, publicKey, message, context, signature }`. Suite 1 is ML-DSA-65 and suite 2 is SLH-DSA-SHA2-192s. All four byte fields are `Uint8Array`. | Resolves to `true` for the supplied message and context. A failure rejects with its native stage and code. |
| `verifyEvidence(bundle, checkpoint, options?)` | `Uint8Array` bundle and `{ trustedGenesis, eventCount, height, executionDigest }`. Supply two independently recorded 48-byte digests and two unsigned `bigint` values. | Resolves to a typed `VerificationReport` with outcome `verified` or `rejected`. Report integers retain their decimal strings. |
| `close()` | Current verifier | Terminates its worker and rejects outstanding calls. Call `initialize()` again for a new verifier. |

```ts
import { initialize, VerificationError, type Checkpoint } from "@aevotum/sdk/browser";

export async function replay(bundle: Uint8Array, checkpoint: Checkpoint, signal: AbortSignal) {
    const verifier = await initialize();
    try {
        const report = await verifier.verifyEvidence(bundle, checkpoint, { signal });
        return report.outcome === "verified" ? report.as_of_height : report.error.code;
    } catch (error) {
        if (error instanceof VerificationError && error.code === "CANCELLED") return;
        throw error;
    }
}
```

The report covers the supplied local endpoint. Offline freshness is `unknown`. Invalid or missing evidence produces the same staged report as Rust; an empty digest view expresses a missing anchor or endpoint digest. The bundle limit is 67,109,107 bytes. Oversize evidence yields the native `format/LIMIT` report without transferring the payload.

## Queue and cancellation

Repeated initialization returns the same verifier until it closes. Each entry point runs one job at a time, admits four waiting jobs and caps total pending input at 80 MiB. `limits` exposes the ceilings. A submission snapshots only the bytes within each typed-array view; callers retain their buffers. Shared and detached inputs are rejected.

All three methods return promises and accept `{ signal }`. Aborting a queued call removes it. Aborting an active call terminates the worker and the remaining queue runs on a fresh instance. Request IDs and worker identity protect later calls from late replies. In Node an idle worker lets the process exit.

`VerificationError` exposes `stage` and `code`. Queue pressure yields `resource/QUEUE_FULL` or `resource/QUEUE_BYTES`. Cancellation and closure yield `lifecycle/CANCELLED` and `lifecycle/CLOSED`. Worker startup or failure yields a host error such as `WORKER_UNAVAILABLE`, `WORKER_TIMEOUT` or `MODULE_UNAVAILABLE`. Byte, suite and bigint type errors retain the boundary stage. A primitive signature result covers that signature only. The evidence report records authorization and local execution as separate checks.

The package includes the project license, notices for the linked Rust dependencies, and the Rust standard-library copyright inventory.
