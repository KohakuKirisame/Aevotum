# aevotum-sdk

**One entry point. Only the capabilities your application needs.**

The lightweight Rust facade for Aevotum's shared authorization components. The current preview exposes project metadata, public namespaces, and Cargo feature wiring. Cryptographic operations, agreement workflows, and RPC adapters are under development.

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
| No default or optional features | `core` and SDK metadata | Depends only on `aevotum-core` |
| `verify` · default | `policy`, `evidence` | Re-exports component namespaces; verification operations are forthcoming |
| `signing` | `signing` | Exposes the provider namespace; excludes Vault storage |
| `agreements` | `agreements`, plus `verify` | Reserves the agreement API namespace |
| `client` | `client` | Reserves the RPC namespace; currently adds no network runtime |

All features can be combined. `agreements` enables `verify`; `signing` and `client` are independent opt-ins. The SDK dependency graph excludes the node, Vault application, Scanner, and CLI.

Features select APIs and dependencies. They never authorize skipping a required signature. A missing algorithm must yield an explicit unsupported result once those operations exist. Cargo combines features enabled through different dependency paths, so `default-features = false` is not a global permission boundary. [Cargo feature semantics](https://doc.rust-lang.org/cargo/reference/features.html)

## Inspect and validate

Run from the repository root:

```bash
python3 scripts/dev.py cargo run --locked -p aevotum-sdk --example features --no-default-features
python3 scripts/dev.py cargo run --locked -p aevotum-sdk --example features --features agreements,signing
python3 scripts/check_sdk_features.py
```

The matrix uses an isolated consumer outside the workspace. It checks the default profile and all 16 explicit combinations, rejects disabled exports, and inspects the resolved dependency graph. These are packaging and compile-time checks; protocol behavior receives its own tests as implementation proceeds.

The SDK composes shared implementations. Applications should not need to understand the internal crate layout to use the public entry point.
