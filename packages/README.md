# Embed Aevotum recovery and evidence

Aevotum replays post-quantum recovery and authorization history locally. Applications keep their existing wallets, release pipelines and networks. Publish a **48-byte checkpoint commitment** in a host-controlled service, transparency log or public chain. A verifier authenticates that external receipt and checks the corresponding evidence offline.

[Developer guide](https://aevotum.dev/sdk/) · [中文使用文档](https://aevotum.dev/zh/sdk/) · [Rust API reference](https://docs.rs/aevotum-sdk/0.1.0-preview.2/aevotum_sdk/)

## Select a binding

| Consumer | Installation and entry point |
|---|---|
| Rust | Follow the [current Cargo installation command](https://aevotum.dev/sdk/#rust) for the versioned registry or Git release. Implement `CheckpointAnchor` for the host's publish and resolve operations. |
| TypeScript / JavaScript | Install the release's `.tgz` with npm. `initialize()` provides the browser/Node worker methods `checkpointCommitment` and `verifyAnchoredEvidence`. |
| Java / Kotlin JVM | Install the Maven project under `bindings/jvm` with `mvn install`, then depend on `dev.aevotum:aevotum-sdk:0.1.0-preview.2`. Java and Kotlin call `dev.aevotum.Verifier` through JNA 5.17.0. |
| Python | Run `python -m pip install ./bindings/python`. Construct `aevotum_sdk.Verifier(library_path)`. The binding uses ctypes. |
| Swift | Add `bindings/swift` as a local SwiftPM package and import `Aevotum`. Link the native library for the selected target. |
| PHP | Register `bindings/php` as a Composer path repository or load `src/Verifier.php`. Instantiate `new Aevotum\Verifier($libraryPath)` with PHP's FFI extension enabled. |
| C++17 / C | Include `aevotum.hpp` or `aevotum.h` from the kit and link `aevotum_sdk_native`. CMake consumers can use `add_subdirectory(bindings/cpp)` and link `Aevotum::SDK`. |

Download and extract the ZIP for your target. It contains headers in `include/`, libraries in `lib/` and the language sources in `bindings/`. In the source repository these bindings live under `packages/sdk-*`. Python, PHP and JVM take a trusted native library path. For SwiftPM set `PKG_CONFIG_PATH` to the kit's `lib/pkgconfig` directory, or pass its include and library paths to the compiler and linker. For CMake set `CMAKE_PREFIX_PATH` to the extracted kit. Place the shared library on the application's runtime library path or embed it with the application. The Windows kit includes the DLL and MSVC import library.

Use the iOS device or simulator static library for the matching Xcode destination and add the kit's headers to the import path. The Android arm64 kit supplies `libaevotum_sdk_native.so` for `jniLibs/arm64-v8a/`. Android Java/Kotlin projects also package JNA's Android AAR and load the native library by its application library name. These mobile builds have separate device and simulator targets. [Download the SDK release](https://github.com/KohakuKirisame/Aevotum/releases/tag/sdk-v0.1.0-preview.2)

## Verify a release or wallet history

1. Select the intended subject under your application's policy. Compute its SHA-256 digest from the artifact, canonical wallet descriptor or immutable manifest. Select the trusted Aevotum genesis and the expected execution endpoint for this subject.
2. Form the ASCII descriptor below. The publisher computes its commitment and writes the 48 bytes to the chosen anchor. Retain the descriptor, receipt locator and Aevotum evidence together.
3. At verification, check the intended subject and authenticate the receipt using the configured external service, log or network. Supply its recorded bytes as the pin. A pin recomputed from the incoming descriptor cannot establish the receipt's authenticity.
4. Verify the bundle with the descriptor and pin. A mismatched pin fails before replay. Successful replay returns `outcome = "verified"` and the exact local height under `as_of_height`. A malformed or incomplete history returns a rejected report. The host decides whether this checkpoint is recent enough for its operation.

```text
aev1:<genesis hex>:<event count>:<height>:<execution digest hex>:<subject SHA-256 hex>
```

Both Aevotum digests contain 48 bytes. The subject digest contains 32 bytes. Hex is lowercase. Numbers are unsigned canonical decimal with no leading zeroes. The event count is at most 1024. The commitment is SHA3-384 of the following concatenation.

```text
ASCII("AEVOTUM/EXTERNAL_CHECKPOINT/v1") || 0x00 ||
genesis[48] || event_count_u64_be || height_u64_be || execution_digest[48] || subject_sha256[32]
```

| Host | Subject and receipt policy |
|---|---|
| Existing wallet | Hash a canonical descriptor identifying the network and account. Use the wallet's independently configured checkpoint record. The wallet or custody contract must enforce recovery before spending authority changes. |
| Sigstore artifact pipeline | Use the SHA-256 of the artifact verified under the expected signer/issuer policy. Carry the Aevotum commitment in a signed attestation predicate. Authenticate the attestation, artifact binding and transparency evidence with the host's Sigstore verifier. |
| AI model platform | Hash an immutable release manifest that covers weights, tokenizer and configuration. Pin the publisher and release identity, then read the commitment from the platform's authenticated release record. |
| Public blockchain | Store the commitment in transaction data or a dedicated contract event. Resolve the intended chain, contract or publisher, inclusion and confirmation policy before passing its bytes to the SDK. |

A verified report describes `local-replay-v1`. Its `freshness` is `unknown` and `distributed_finality` is `not_applicable`. The external receipt is evaluated under the host's own trust model. The report proves the N0 history through the selected endpoint. The application's release-signing or asset-ownership policy supplies the authority attaching that history to an external object.

```python
from aevotum_sdk import Verifier

sdk = Verifier(library_path)
descriptor = f"aev1:{trusted_genesis}:{expected_endpoint}:{artifact_sha256_hex}"
report = sdk.verify_anchored_evidence(bundle_bytes, descriptor, authenticated_receipt_bytes)
if report["outcome"] == "verified":
    print(report["as_of_height"])
```

Use the same arguments with Kotlin/Java `verifyAnchoredEvidence(bundle, descriptor, pin)`, Swift `Verifier.verifyAnchoredEvidence(bundle, checkpoint: descriptor, pin: pin)`, PHP `$sdk->verifyAnchoredEvidence($bundle, $descriptor, $pin)` or C++ `aevotum::verify_anchored_evidence(bundle, descriptor, pin)`. Python and PHP return parsed JSON. JVM returns a JSON string, Swift returns UTF-8 data and C++ returns a string. Native errors preserve the ABI code. `-2` means invalid descriptor, `-3` means mismatched or invalid pin. The native ABI exposes public verification data and uses caller-owned buffers. Secret handling and state-changing operations belong to the wallet or release host.

## Run the public example

Download the example ZIP alongside the SDK. It contains a synthetic release manifest, a recovery bundle, a checkpoint descriptor, a saved test pin and the expected report. Extract it into an empty directory. Use the same files for each language. The expected report has `outcome = "verified"`, `as_of_height = "31"`, six accepted operations and five rejected attempts. [Download the example](https://github.com/KohakuKirisame/Aevotum/releases/download/sdk-v0.1.0-preview.2/aevotum-checkpoint-example.zip)

### Rust

A new consumer needs Rust 1.100 or later. These commands create an independent Cargo project using the tagged release. The [installation guide](https://aevotum.dev/sdk/#rust) tracks availability of the equivalent crates.io version.

```sh
cargo new verify-release
cd verify-release
cargo add --git https://github.com/KohakuKirisame/Aevotum --tag sdk-v0.1.0-preview.2 aevotum-sdk --features client
curl -fsSL https://raw.githubusercontent.com/KohakuKirisame/Aevotum/sdk-v0.1.0-preview.2/crates/sdk/examples/verify_checkpoint.rs -o src/main.rs
cargo run --release -- /absolute/path/to/extracted-example
```

### Node.js and TypeScript

Install the release tarball, then run this ES module with Node.js 24. From the extracted example directory, run `node verify.mjs`.

```js
import { readFile } from "node:fs/promises";
import { initialize } from "@aevotum/sdk/node";
const sdk = await initialize();
try {
    const report = await sdk.verifyAnchoredEvidence(await readFile("recovery.evidence"),
        await readFile("checkpoint.txt", "utf8"), await readFile("pin.bin"));
    console.log(report.outcome, report.as_of_height);
} finally {
    sdk.close();
}
```

The browser entry accepts the same descriptor string and Uint8Array inputs. For file pickers, check `File.size` against `limits.evidenceBytes` before reading the evidence into memory.

### Native hosts

Install a binding from the matching native kit as described above. Run this Python program from the extracted example directory, passing the absolute path to the native library as its only argument.

```python
import hashlib
from pathlib import Path
import sys
from aevotum_sdk import Verifier

sdk = Verifier(sys.argv[1])
descriptor = Path("checkpoint.txt").read_text(encoding="ascii")
subject = hashlib.sha256(Path("release.json").read_bytes()).hexdigest()
if descriptor.rsplit(":", 1)[-1] != subject:
    raise ValueError("release manifest differs from the expected subject")
report = sdk.verify_anchored_evidence(Path("recovery.evidence").read_bytes(),
                                      descriptor, Path("pin.bin").read_bytes())
print(report["outcome"], report["as_of_height"])
```

For Java, Kotlin, Swift, PHP and C++, the release source contains complete consumer programs that load these three inputs and invoke the installed binding. The pin and bundle travel as raw bytes. Decimal report values remain strings, including heights above JavaScript's safe integer range. [Java](https://github.com/KohakuKirisame/Aevotum/blob/sdk-v0.1.0-preview.2/crates/sdk-native/tests/consumers/Probe.java) · [Kotlin](https://github.com/KohakuKirisame/Aevotum/blob/sdk-v0.1.0-preview.2/crates/sdk-native/tests/consumers/Probe.kt) · [Swift](https://github.com/KohakuKirisame/Aevotum/blob/sdk-v0.1.0-preview.2/crates/sdk-native/tests/consumers/main.swift) · [PHP](https://github.com/KohakuKirisame/Aevotum/blob/sdk-v0.1.0-preview.2/crates/sdk-native/tests/consumers/probe.php) · [C++](https://github.com/KohakuKirisame/Aevotum/blob/sdk-v0.1.0-preview.2/crates/sdk-native/tests/consumers/probe.cpp)

For a Sigstore pipeline, verify the expected attestation type and signer identity using the platform's verification policy before extracting the commitment. [Sigstore attestation verification](https://docs.sigstore.dev/cosign/verifying/attestation/)
