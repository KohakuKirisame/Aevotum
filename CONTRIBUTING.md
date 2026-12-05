# Contributing to Aevotum

Aevotum is an early research preview. Small, reviewable contributions help establish a dependable foundation.

## Development

```bash
python3 scripts/bootstrap.py
python3 scripts/check.py
```

Use the pinned toolchain and committed lockfile. Public documentation and code comments are written in English. Keep generated build products, local data, and secret material out of Git.

## Changes we value

- Strict, bounded parsing and unambiguous canonical encoding.
- Adversarial cases that expose authorization, replay, or recovery mistakes.
- Standard-compatible cryptographic providers and clearly sourced vectors.
- Independent implementations and reproducible comparisons.
- Small APIs and dependencies that respect the SDK's optional features.

## Review principles

Keep shared protocol logic in one implementation. State transitions should receive their state, height, registry, and entropy explicitly; filesystem and network work belong in adapters.

Count distinct participants, preserve every required signature component, and keep payment and recovery authority separate. An unfinished capability must be absent or fail explicitly. Never add a placeholder verifier that accepts an operation.

Describe what changed, why it changed, and how it was checked. Identify which results are implementation tests, bounded model checks, or proofs. Tests should exercise behavior and failure boundaries.

The SDK feature matrix runs through `scripts/check.py`. Update its dependency expectations deliberately when integrating a provider, while preserving the exclusion of full product applications and the offline default.

## Licensing and dependencies

Aevotum is licensed under [Apache-2.0](LICENSE). Contributions intentionally submitted for inclusion are provided under the same license, as described in Section 5. Retain applicable copyright and third-party notices.

Every workspace crate inherits `license.workspace = true`. The bootstrap installs the exact `cargo-deny` version recorded in `Cargo.toml`. The standard checks and GitHub Actions run the dependency license policy in [deny.toml](deny.toml).

```bash
# Run the license gate independently.
python3 scripts/check_licenses.py
```

The gate covers all workspace members and features, including development, build, and target-specific dependencies, with the committed lockfile. It also checks unpublished workspace crates. Apache-2.0, MIT, and BlueOak-1.0.0 are allowed; `minicbor` uses BlueOak-1.0.0. A dependency's SPDX expression must be satisfiable using the allowed licenses. Review other licenses before changing the policy, and preserve the required third-party notices when distributing software.

An exact-version exception permits Unicode-3.0 for `unicode-ident` 1.0.27,
an SLH-DSA build dependency. Its expression is `(MIT OR Apache-2.0) AND
Unicode-3.0`; we use the MIT arm and retain both notices in
[third-party/unicode-ident-1.0.27](third-party/unicode-ident-1.0.27/README.md).
Review the notice requirements again before extending the exception.
