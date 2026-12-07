# Aevotum TypeScript SDK

`@aevotum/sdk` verifies canonical intents, ML-DSA-65 and SLH-DSA-SHA2-192s signatures, and local-replay-v1 evidence in a dedicated worker. Node.js and the browser use the same Rust WebAssembly verifier and VerificationReport v1. The installed package has zero npm runtime dependencies.

## SDK checkpoint

**0.1.0-preview.2** pairs with Rust `aevotum-sdk 0.1.0-preview.2` with `verify` and `client`, wasm-bindgen 0.2.130, `local-replay-v1` and `verification-report-v1`. The external consumer gate runs the installed tarball on Node.js 24.17.0 and Chromium 158.0.8127.107, on macOS ARM64 and Linux x86_64. The browser test uses a real module worker. The package's Node engine field states the installation minimum. The run's `runtime-matrix.json` identifies the exact tested executables and records the native, Node and Chromium observations for every input.

Download the versioned tarball and its SHA-256 from the project site, or build it from the pinned checkout. Save the checksum with the archive. CI also provides the package manifest with per-file hashes, the comparison matrix, and a synthetic recovery bundle for the examples. [Download and browser demo](https://aevotum.dev/docs/#typescript)

## Build and install

Start in an Aevotum checkout with Python 3.11+, Node.js 24, npm and a native linker. Install the pinned tools, then build a local preview tarball.

```sh
python3 scripts/bootstrap.py
python3 scripts/dev.py rustup target add wasm32-unknown-unknown
python3 scripts/dev.py cargo install --locked --version 0.2.130 wasm-bindgen-cli --root .tools/wasm-bindgen
python3 scripts/pack_sdk.py --output .local/sdk-pack
```

The output includes the tarball and a file inventory with the tarball and WASM SHA-256 digests in `package-manifest.json`. From another project, install the tarball directly. CI provides the tarball in the **verify-only-js-sdk** artifact. Use a fresh output directory for each build.

```sh
npm install --offline /absolute/path/to/aevotum-sdk-0.1.0-preview.2.tgz
```

With the same build tools, `npm pack` in the checkout’s `packages/sdk-js/` directory also prepares the complete package. In a source checkout run the full consumer check with `python3 scripts/check_js_sdk.py --output .local/js-gate --browser /path/to/chrome`. Add `--require-checkpoint-runtimes` to require the exact checkpoint versions. The check regenerates native answers, installs the tarball outside the workspace and runs TypeScript, Node and Chromium against the installed files.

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

Serve the consumer directory locally to open the request inspector or the bilingual evidence verifier. The latter saves compact UTF-8 JSON and compares an archived file with freshly verified bytes.

```sh
python3 -m http.server 8000 --bind 127.0.0.1
# Request inspector: http://127.0.0.1:8000/node_modules/@aevotum/sdk/examples/browser.html
# Evidence verifier: http://127.0.0.1:8000/node_modules/@aevotum/sdk/examples/replay.html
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

## Reproduce and archive a report

The CI artifact includes `demo/recovery.evidence`. Obtain the synthetic trusted genesis and the `endpoints.recovery` triple from the pinned source's `crates/evidence/tests/fixtures/reports/cases.json`. To regenerate the same public sample from source, run `python3 scripts/preview_reports.py --output .local/preview` and select `.local/preview/histories/recovery.evidence`. For your own bundle, supply your own independent checkpoint.

The file examples bound the input before reading it. The Node example emits exactly the compact report bytes, with no trailing newline. Exit status is zero for a verified history and one for rejection. The browser's **Save JSON report** produces the same file. The terminal height and event counts are decimal strings, including `18446744073709551615`.

```sh
node node_modules/@aevotum/sdk/examples/replay.mjs recovery.evidence \
  23a499137752ee08769112a3bec5ebb5451079be32c5c24ce80ab9008ab3f10907d8db0714f270666bf8829f14a258a8 \
  18 31 dd5d8afd1aacabc73255a0cf476833463a0b59688fed468363264e2e8f3e8687043b86e7a422eb193818f6c49feb88f5 > report.json
```

Archive the original input, independent checkpoint, package identity and report together. In an external consumer, inspect the published contract and restore the exact height like this:

```js
import { readFile } from "node:fs/promises";
import contract from "@aevotum/sdk/compatibility.json" with { type: "json" };
import schema from "@aevotum/sdk/verification-report-v1.schema.json" with { type: "json" };

const stored = JSON.parse(await readFile("report.json", "utf8"));
if (stored.report_profile !== contract.schema.profile) throw new Error("Unsupported report profile");
if (stored.outcome === "verified") console.log(BigInt(stored.as_of_height));
console.log(schema.title);
```

## Compatibility and upgrades

The shipped `compatibility.json` pins the package and Rust versions, subpath exports, public declarations, report schema digest, dependency locks, exception stage/code pairs, file list and regression fingerprints. Verify refusal details in `report.error`; its permitted stages and codes are defined in the report schema. Exceptions from initialization, input conversion, resource admission and primitive verification use `VerificationError`.

Pin an exact preview version when archiving evidence. A different preview gets its own tarball and compatibility contract. Before adopting one, compare contracts and run the external-consumer gate with representative original inputs and independently saved checkpoints. For the same report profile and checkpoint, compare complete JSON bytes, including the error stage, cause and event index. Restore protocol integers with `BigInt(decimalString)`. A matching schema checks the document's shape; replay establishes the history. Cross-runtime parity exercises the shared Rust implementation.

The release matrix includes 12 paired authorization histories. One valid history records the actual operation decision. A receipt produced at a different height is rejected on replay of the same command, exposing the actual rejection cause and index. These checks cover distinct-member quorum, both required signatures, wrong chain or purpose, duplicate membership, and old authority after recovery.


## Verify an externally anchored checkpoint

```ts
import { initialize } from "@aevotum/sdk";
const sdk = await initialize();
try {
    const report = await sdk.verifyAnchoredEvidence(bundle, descriptor, authenticatedCommitment);
    if (report.outcome === "verified") console.log(report.as_of_height);
} finally {
    sdk.close();
}
```

The publisher computes the 48-byte payload with `await sdk.checkpointCommitment(descriptor)`. The verifier receives that payload from an independently authenticated receipt. An anchor error rejects the promise. Local history failures return a report with `outcome: "rejected"`. Both operations run in the existing worker. [Checkpoint and embedding guide](https://github.com/KohakuKirisame/Aevotum/blob/sdk-v0.1.0-preview.2/packages/README.md)
