# aevotum-sdk

**One entry point. Only the capabilities your application needs.**

The lightweight Rust facade for Aevotum's shared authorization components. The current preview exposes canonical intent encoding, domain-separated identifiers, project metadata and Cargo feature wiring. Signature operations, agreement workflows and RPC adapters are under development.

## Add it to an application

The package is not yet published. Use a local path and adjust it to your checkout:

```toml
[dependencies]
aevotum-sdk = { path = "../Aevotum/crates/sdk", default-features = false, features = ["verify", "agreements"] }
```

A working metadata example:

```rust
use aevotum_sdk::{IMPLEMENTATION_STAGE, SDK_VERSION};

fn main() {
    println!("Aevotum SDK {SDK_VERSION}; stage: {IMPLEMENTATION_STAGE}");
}
```

## Choose a profile

| Selection | Public surface | Current behavior |
|---|---|---|
| No default or optional features | `core` and SDK metadata | Canonical encoding and SHA3-384 IDs through `aevotum-core`; no network or storage runtime |
| `verify` · default | `policy`, `evidence` | Re-exports component namespaces; verification operations are forthcoming |
| `signing` | `signing` | Exposes the provider namespace; excludes Vault storage |
| `agreements` | `agreements`, plus `verify` | Reserves the agreement API namespace |
| `client` | `client` | Reserves the RPC namespace; currently adds no network runtime |

All features can be combined. `agreements` enables `verify`; `signing` and `client` are independent opt-ins. The SDK dependency graph excludes the node, Vault application, Scanner, and CLI.

Features select APIs and dependencies. They never authorize skipping a required signature. A missing algorithm must yield an explicit unsupported result once those operations exist. Cargo combines features enabled through different dependency paths, so `default-features = false` is not a global permission boundary. [Cargo feature semantics](https://doc.rust-lang.org/cargo/reference/features.html)

## Inspect and validate

The `aevotum_sdk::core` module exposes `Intent`, its four payload variants,
`encode_intent`, `decode_intent`, `encode_policy`, and typed IDs. The encoding
entry points return `CanonicalIntent` with immutable `as_bytes()`, `intent()`
and `id()` accessors. `key_id`, `policy_digest`, `subject_id`,
`recovery_commitment`, `target_digest`, `registry_digest` and `genesis_digest`
use distinct SHA3-384 domains. `encode_key_pop` constructs a proof-of-possession
message for a future signature provider.

A canonical message is format-checked, not authorized. The decoder rejects
unsupported versions, unknown fields and suites, duplicate fields,
nonminimal encoding, unordered sets and oversized inputs. It does not check
signatures, current balances, epochs or nonces. The preview has no successful
authorization API.

`to_diagnostic_json()` displays the full canonical field map: unsigned integers
are decimal strings, byte strings are `{"bytes":"hex"}`, and map keys are
decimal field numbers. This preserves all 64-bit values. Sign the canonical
bytes, never the JSON display or the intent ID.

Run from the repository root:

```bash
python3 scripts/dev.py cargo run --locked -p aevotum-sdk --example features --no-default-features
python3 scripts/dev.py cargo run --locked -p aevotum-sdk --example features --features agreements,signing
python3 scripts/dev.py cargo run --locked -p aevotum-sdk --example encoding --no-default-features
python3 scripts/check_sdk_features.py
```

Inspect an existing binary intent file with:

```bash
python3 scripts/dev.py cargo run --locked -p aevotum-cli -- intent inspect path/to/intent.cbor
```

The inspector limits input to 128 KiB and labels its JSON output
`canonical_encoding_only`. It performs no signing, submission or ledger change.

The matrix uses an isolated consumer outside the workspace. It checks the default profile and all 16 explicit combinations, executes the encoding example, rejects disabled exports, and inspects resolved dependencies and provider features. Core regression tests cover format rejection, digest binding and synthetic known answers; signature and authorization validation remain separate.

The SDK composes shared implementations. Applications should not need to understand the internal crate layout to use the public entry point.

## License

Licensed under the [Apache License, Version 2.0](../../LICENSE). See [NOTICE](../../NOTICE) for attribution. Third-party dependencies retain their respective licenses.
