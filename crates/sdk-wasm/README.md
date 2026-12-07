# Offline WebAssembly verifier

Build this ES module from the source checkout to verify public byte strings in memory. It calls the Rust SDK with only the `verify` feature. The same RustCrypto providers check ML-DSA-65 and SLH-DSA-SHA2-192s on the native and WebAssembly paths. The adapter exposes seven functions for parsing, derivation and verification. [Rust SDK reference](../sdk/README.md)

## Build

Use Python 3.11+ and the pinned Rust toolchain. The CLI and library versions of wasm-bindgen must match.

```sh
python3 scripts/bootstrap.py
python3 scripts/dev.py rustup target add wasm32-unknown-unknown
python3 scripts/dev.py cargo install --locked --version 0.2.130 wasm-bindgen-cli --root .tools/wasm-bindgen
python3 scripts/check_wasm.py --build-only --output .local/wasm-build
```

The build remaps checkout and Cargo cache paths in the linked module. Keep `pkg/` together, including its `snippets/` directory. Load the module from trusted build bytes. The following example runs from the checkout using Node.js 24.

```sh
node --input-type=module <<'JS'
import { readFile } from "node:fs/promises";
import { loadVerifier } from "./.local/wasm-build/pkg/loader.mjs";
const bytes = await readFile(".local/wasm-build/pkg/aevotum_sdk_wasm_bg.wasm");
const verifier = await loadVerifier(bytes);
const payment = await readFile("crates/policy/tests/fixtures/spend.cbor");
const { intentId, exactFee } = verifier.inspectIntent(payment);
console.log(Buffer.from(intentId).toString("hex"), exactFee); // fee is 1n
JS
```

A browser host supplies the same module and protocol bytes. After initialization all verifier calls run synchronously. The module needs WebAssembly with BigInt integration, ECMAScript modules, typed arrays and UTF-8 text encoders/decoders. `loadVerifier` returns the same verifier for the same module-byte object. A different object after successful initialization raises `host/ALREADY_INITIALIZED`. Missing host capabilities, invalid loader arguments and unreadable modules raise `host/UNSUPPORTED_RUNTIME`, `host/INVALID_MODULE_BYTES` and `host/MODULE_UNAVAILABLE` respectively.

## Inputs and outputs

| Function | Inputs | Result |
| --- | --- | --- |
| `validateCbor(bytes)` | At most 131,072 bytes of the supported canonical CBOR subset | Returns normally on success. |
| `inspectIntent(bytes)` | A canonical protocol intent under the same cap | Owned `canonical` and `intentId` byte arrays, `diagnosticJson`, and bigint `validFromHeight`, `expiresAtHeight`, `exactFee`. |
| `keyId(suite, publicKey)` | Registered suite and its exact public-key length | 48-byte domain-separated key ID. |
| `registryDigest()` | Current suite registry | 48-byte registry digest. |
| `genesisDigests(bytes)` | Canonical genesis configuration, at most 131,072 bytes | 48-byte values in `genesis`, `subject`, `paymentPolicy`, `recoveryPolicy`, `recoveryCommitment` and `target`. The target uses recovery sequence zero. |
| `verifySignature(suite, key, message, context, signature)` | Suite 1 takes a 1,952-byte key and 3,309-byte signature. Suite 2 takes a 48-byte key and 16,224-byte signature. Message limit 131,072 bytes, context limit 255 bytes. | Returns `true` for a verified primitive signature. |
| `verifyEvidence(bundle, trustedGenesis, eventCount, height, executionDigest)` | A local-replay-v1 bundle, two external 48-byte digests and two unsigned bigint values | UTF-8 text of the native VerificationReport v1 JSON, including staged rejections and the verified local height on success. |

Pass bytes as ordinary, unshared `Uint8Array` views. Subarrays retain their offset and length. Node.js buffers work. The boundary validates lengths before copying into WebAssembly. Detached and out-of-bounds views raise `boundary/INVALID_BYTES`. The evidence cap is 67,109,107 bytes. A larger input returns a format-stage `LIMIT` report with a null input digest. Domain and format errors include their native code. A malformed JS suite value raises `boundary/INVALID_SUITE_ID`. A well-typed, unknown suite yields `UNKNOWN_SUITE` at the digest or signature stage.

Supply `eventCount` and `height` as `bigint` in the range `0n` through `18446744073709551615n`. The adapter rejects JavaScript numbers, strings and other types with `boundary/INVALID_U64_TYPE`. Out-of-range bigint values raise `boundary/U64_OUT_OF_RANGE`. Protocol integers in diagnostic JSON and report JSON use decimal strings. Construct the expected endpoint from an independently saved record. A missing digest can be represented by an empty byte array to obtain the native trust or endpoint rejection.

```js
const text = verifier.verifyEvidence(bundle, trustedGenesis, 18n, 31n, executionDigest);
const report = JSON.parse(text);
if (report.outcome === "verified") console.log(report.as_of_height);
else console.log(report.error.stage, report.error.code, report.error.event_index);
```

A primitive signature result covers the supplied message and context. A successful evidence report also checks genesis, authorization and ordered local transitions up to the supplied endpoint. Offline freshness is unknown. [VerificationReport fixtures and schema](../evidence/tests/fixtures/reports/README.md)

## Reproduce the runtime checks

Install Node.js 24 and Chromium or Chrome. Use a fresh output directory for each run.

```sh
python3 scripts/check_wasm.py --output .local/wasm-check --browser /path/to/chrome
```

The check regenerates six frozen reports, builds native Rust answers from public synthetic fixtures, then runs the linked WebAssembly in Node.js and headless Chromium. It compares all canonical bytes, eight digest domains, both signature families, stage codes and complete report strings, including `u64::MAX` and input caps. A local fixture server feeds the browser harness. Verification runs with in-memory inputs and the harness disables browser fetch during the comparison.

`verification.json` records tool versions, module size/hash, linked memory limits and command durations. Per-runtime JSON records observed linear memory and timings; `dependencies.json` records the target runtime graph. The linked module reserves a 4 MiB stack and caps linear memory at 512 MiB. The checks exercise these settings without measuring peak stack use. The cross-runtime comparison uses shared Rust implementations. The installed TypeScript gate adds 12 paired authorization histories, per-input observations and repeat report export against the frozen package checkpoint. Application developers can install the typed SDK tarball for worker isolation, cancellation and packaged module loading. [TypeScript SDK](../../packages/sdk-js/README.md)
