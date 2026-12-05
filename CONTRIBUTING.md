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
