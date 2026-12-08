<div align="center">
  <img src="assets/brand/aevotum-banner.svg" alt="Aevotum — ownership beyond algorithms" width="100%" />
  <br />
  <p><strong>Hold for the long horizon. Verify across generations.</strong></p>
  <p>An embeddable post-quantum recovery and evidence kernel for wallets, artifact pipelines, AI model registries and blockchains.</p>
  <p><code>PQC-FIRST</code> &nbsp; <code>CRYPTO-AGILE</code> &nbsp; <code>RUST 2024</code> &nbsp; <code>RESEARCH PREVIEW</code> &nbsp; <a href="LICENSE"><code>APACHE-2.0</code></a></p>
  <p>
    <a href="#the-long-game">The vision</a> ·
    <a href="#one-foundation-many-worlds">Use cases</a> ·
    <a href="#start-building">Quick start</a> ·
    <a href="crates/sdk/README.md">SDK</a> ·
    <a href="assets/brand/README.md">Brand assets</a>
  </p>
</div>

---

> **Project stage · N1 research devnet and N0 local preview**  
> Canonical encoding, SHA3-384 identifiers, real ML-DSA-65 / SLH-DSA-SHA2-192s signatures, participant thresholds and account-registration authorization are available through the SDK. The local executor runs payments and frozen-target recovery with resource budgets, an in-memory Store and journals that a fresh process can replay. A local Python reference independently checks protocol semantics using shared signature providers. Offline evidence bundles require an explicit trusted genesis and expected endpoint. The Security Scanner inventories repository cryptography, exports CycloneDX CBOMs and compares policy observations. The Vault CLI backs up individual keys and exchanges reviewed signatures between offline members. Vault Desktop 0.5.0 opens independently pinned N1 account proofs, prepares test-asset payments and signs reviewed transactions in its separate custody window. Four CometBFT validators order the same Rust application state under a fixed research genesis. The Rust agreement verifier uses the same account and threshold rules to verify earlier document rounds after a key change. The verify-only TypeScript SDK runs both signature families and replays local evidence in browser and Node.js workers. The external checkpoint interface binds an application subject and a local history to a 48-byte commitment. Wallets, Sigstore pipelines, AI model registries and chain clients can verify the same evidence. Desktop, CLI, native SDK and WebAssembly share VerificationReport v1. [Agreement guide](crates/sdk/AGREEMENTS.md) · [SDK usage guide](https://aevotum.dev/sdk/) · [Language SDKs](packages/README.md) · [Rust SDK on crates.io](https://crates.io/crates/aevotum-sdk/0.1.0-preview.3) · [TypeScript download and browser demo](https://aevotum.dev/docs/#typescript) · [Package and upgrade guide](packages/sdk-js/README.md) · [WebAssembly guide](crates/sdk-wasm/README.md) · [Desktop guide](apps/vault-desktop/README.md) · [N0 Preview reports](#n0-preview-reports) · [Project website](https://aevotum.dev/)

## The long game

**Algorithms have lifetimes. Ownership deserves a future.**

Aevotum is building a foundation for commitments that must survive changing keys, changing organizations, and changing cryptography. The ambition is simple: what you authorize today should remain intelligible and verifiable to someone you have never met, years from now.

Post-quantum signatures are the starting point. **Crypto agility is the long game.**

<table>
  <tr>
    <td width="33%" valign="top">
      <h3>✧ Quantum-era foundations</h3>
      <p>Explore authorization built on standardized post-quantum signatures, with heterogeneous signature families and explicit policy semantics.</p>
    </td>
    <td width="33%" valign="top">
      <h3>∞ Continuity of control</h3>
      <p>Keep a stable identity while keys evolve. Bind recovery to independently established authority and preserve the history behind each transition.</p>
    </td>
    <td width="33%" valign="top">
      <h3>↗ Cryptography in motion</h3>
      <p>Make algorithm migration a first-class protocol concern: versioned suites, clear activation rules, and evidence that can cross generations.</p>
    </td>
  </tr>
</table>

### Designed for a world that will not stand still

| Design pillar | What it is built to enable |
|---|---|
| **Post-quantum authorization** | ML-DSA-65 and SLH-DSA-SHA2-192s as the initial signature targets, drawing on lattice-based and hash-based cryptography. |
| **Heterogeneous signatures** | An explicit AND policy: every required component must verify before a participant contributes authority. |
| **Precommitted recovery** | Independently registered recovery authority, with versioned transitions and a clearly defined freeze boundary. |
| **Cryptographic agility** | Replace keys and algorithms through explicit lifecycle rules while preserving the meaning of authorization. |
| **Portable evidence** | Bring the intent, authorization history, and verification material together so applications can evaluate a claim independently. |
| **End-to-end thinking** | Extend the analysis from wallets to validator credentials, consensus evidence, state proofs, and interoperability. |

These are the target architecture. The initial signature standards are [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) and [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).

## One foundation, many worlds

Aevotum starts with long-term asset control and reaches into a broader question: **who had the authority to make this commitment, and can we still verify it?**

| Application | The opportunity |
|---|---|
| **Long-term custody & treasuries** | Build for key succession, independent recovery, and assets that remain under clearly defined control. |
| **Digital agreements** | Bind multiple parties to the same document version and preserve cryptographically verifiable signing evidence. |
| **Credentials & attestations** | Follow an issuer's authority through key rotation, status updates, and revocation. |
| **Software & model releases** | Authenticate release manifests and maintain a verifiable chain of publishing authority. |
| **Organizational approvals** | Express roles, thresholds, and intent across teams and generations of custodians. |
| **Devices & services** | Give long-lived identities a path for evolving credentials and authorization. |

**A wallet is one application. A durable trust layer opens many more.**

## Four products. One shared core.

| Component | Role | Current stage |
|---|---|---|
| **Aevotum SDK** | A lightweight entry point for application developers, with opt-in functionality. | Rust encoding, authorization and local transitions, with a typed offline verifier for browser and Node.js workers |
| **Aevotum Vault** | Offline authorization, long-term custody, and recovery tooling. | Encrypted key backups, request review, offline signing and recovery submission |
| **Aevotum Security Scanner** | Evidence-based discovery of cryptographic dependencies and migration obstacles. | Source and lockfile scans, CycloneDX 1.6/1.7 CBOMs, GitHub Action, policy inventory and diff |
| **Aevotum Network** | A settlement and authorization layer for ordered, verifiable state transitions. | N0 local executor and a four-validator N1 research devnet with offline proofs and snapshot recovery |

```mermaid
flowchart LR
    Apps[Wallets · Agreements · Credentials] --> SDK[Aevotum SDK]
    Vault[Aevotum Vault] --> SDK
    SDK --> Core[Shared authorization core]
    Scanner[Security Scanner] --> Core
    Network[Aevotum Network] --> Core
    SDK -. optional RPC client .-> Network
```

One repository keeps the implementation coherent. Internal crates keep responsibilities precise. The SDK keeps the application interface approachable.

## Four-validator N1 research devnet

Run a fixed four-validator network on loopback with CometBFT v0.38.27 and the Rust application. Finality requires three equal-weight Ed25519 validators. Native test-asset operations use their registered post-quantum application keys. The acceptance run partitions four live validators into two pairs, restores connectivity, verifies conflicting payments, and recovers a node from a checkpoint-authenticated snapshot. N1 is available for local research. The public testnet and independent operators are separate milestones.

```sh
python3 scripts/bootstrap.py
# Put Go 1.27.4 on PATH.
python3 scripts/check_n1.py --output .local/n1-check
```

For application height H, verify the account or receipt against the AppHash signed at H+1. The light client starts with an independently obtained research genesis or saved checkpoint. Vault can import the resulting checkpoint and wallet proof for offline review. [Network setup, proof commands and fault tests](network/n1/README.md) · [N1 acceptance workflow](https://github.com/KohakuKirisame/Aevotum/actions/workflows/n1.yml)

## Vault Desktop

Start in **Wallet** to import an independent network checkpoint and an account proof, inspect available and reserved test assets, and prepare a payment to another proved account. **Verification** holds request review, evidence reports and the account history. **Signing and recovery** opens the isolated custody window for encrypted-key approval, two-party agreements and frozen-target recovery. The wallet shows the height its balance covers. Save public network addresses with an optional label for later sessions. After restart, verify a fresh checkpoint and proof to see a balance or prepare a payment.

Install the preview from the macOS ARM64 disk image or the Windows x86_64 current-user installer. The macOS application has an ad-hoc resource seal and has not been notarized. The Windows installer is unsigned and uses an existing Microsoft Edge WebView2 runtime. The workspace supports English, Simplified Chinese and Traditional Chinese with light, dark and system appearances. [macOS ARM64 DMG](https://github.com/KohakuKirisame/Aevotum/releases/download/vault-desktop-v0.5.0/Vault-Desktop-macOS-arm64.dmg) · [Windows x86_64 installer](https://github.com/KohakuKirisame/Aevotum/releases/download/vault-desktop-v0.5.0/Vault-Desktop-Windows-x86_64-setup.exe) · [SHA-256 checksums](https://github.com/KohakuKirisame/Aevotum/releases/download/vault-desktop-v0.5.0/SHA256SUMS.txt)

The full regression installs the package in a fresh destination, opens real system file dialogs and compares accepted and rejected exports with the CLI. Run it in a clean GUI test account with Node.js 24.17.0, Python 3.11+ and the pinned Rust toolchain. On Windows use `python`.

```sh
python3 scripts/check_desktop.py --installed --output .local/desktop-check
```

Component tests, Rust command tests, native WebView checks, installed-app results and license checks have separate evidence. [Desktop guide](apps/vault-desktop/README.md) · [Software and native CI](https://github.com/KohakuKirisame/Aevotum/actions/workflows/ci.yml)

## Verify an earlier agreement after a key change

Two subjects approve the same blinded document commitment. A separate payment authorization fixes the fee. An amendment points to the preceding confirmed record. The example registers both rounds, rotates a business policy with cold recovery consent, and independently replays the original record through the new endpoint.

```sh
python3 scripts/check_agreements.py --output .local/agreements
```

Open `inputs/original-report.json` in the output directory to compare the signing epoch with the current epoch. The source-checkout Rust API is available with `features = ["agreements"]`. [Signing and verification guide](crates/sdk/AGREEMENTS.md)

## Start building

From a local checkout, with Python 3.11+, Git, and a native linker available:

```bash
# Install pinned Rust and cargo-deny inside this checkout.
python3 scripts/bootstrap.py

# Inspect the current implementation stage.
python3 scripts/dev.py cargo run --locked -p aevotum-cli -- status

# Explore the SDK's smallest build profile.
python3 scripts/dev.py cargo run --locked -p aevotum-sdk \
  --example features --no-default-features

# Construct and decode a synthetic canonical intent without optional features.
python3 scripts/dev.py cargo run --locked -p aevotum-sdk \
  --example encoding --no-default-features

# Verify synthetic registration and 2-of-3 recovery authorization without signing.
python3 scripts/dev.py cargo run --locked -p aevotum-sdk \
  --example authorization --no-default-features --features verify

# Run a synthetic payment and recovery sequence using the offline SDK.
python3 scripts/dev.py cargo run --locked -p aevotum-sdk \
  --example transitions --no-default-features --features verify

# Write recovery journals and verify them in fresh CLI processes.
python3 scripts/recovery_demo.py --output .local/recovery-demo

# Export synthetic evidence and verify it against producer-recorded endpoints.
python3 scripts/evidence_demo.py --output .local/evidence-demo

# Generate the frozen N0 Preview reports and their reproducible input bundles.
python3 scripts/preview_reports.py --output .local/n0-preview

# Produce synthetic security inventories and compare their findings.
python3 scripts/scanner_demo.py --output .local/scanner-demo

# Restore two logical signers from encrypted backups and submit a synthetic recovery.
python3 scripts/vault_demo.py --output .local/vault-demo

# Run the integrated recovery and its fault controls from a new directory (Unix).
python3 scripts/demo_recovery.py --output .local/integrated-recovery

# Run license checks, formatting, Clippy, tests, the SDK matrix and the Unix recovery demo.
python3 scripts/check.py
```

The bootstrap keeps Rust and the pinned license checker under `.tools/` and leaves shell startup files unchanged.

### Bring only what you need

Install the preview from crates.io in an existing Cargo project. The default profile verifies offline. Enable `client` for external checkpoint anchoring.

```sh
cargo add aevotum-sdk@=0.1.0-preview.3 --features client
```

The equivalent manifest pins the release and selects offline verification and external checkpoint anchoring.

```toml
[dependencies.aevotum-sdk]
version = "=0.1.0-preview.3"
default-features = false
features = ["verify", "client"]
```

| Feature | Purpose |
|---|---|
| `verify` · default | Real signatures, authorization, local transitions and offline evidence. |
| `signing` | Key generation and signing with caller-supplied entropy; no Vault storage. |
| `agreements` | Two-party agreement construction, historical verification and atomic registration; also enables `verify`. |
| `client` | Checkpoint commitments and a host-supplied log or chain receipt adapter. |
| `cnsa2` | Application ML-DSA-87 verification, ML-KEM-1024 and SHA-384. Add `signing` for ML-DSA-87 key generation and signing. |

The always-available `core` entry point provides bounded encoding, decoding and domain-separated IDs. A canonical message establishes format validity; it does not establish authorization or ledger acceptance. The SDK does not depend on the complete node, Vault application, Scanner, or CLI. See the [SDK guide](crates/sdk/README.md) for API usage and build profiles.

Policy verification checks each participant's complete AND of signatures and
counts distinct participants toward the threshold. It verifies all submitted
components, including those beyond the threshold, and every new key's
operation-bound proof of possession. An `AuthorizedIntent` binds the immutable
intent and relevant epoch, policy and nonce; its `recheck` method detects stale
authorization against current caller-trusted state. The reducer reads its current
derived ledger state, verifies authorization, and returns a complete next state.
BEGIN reserves the completion fee and freezes its target; pending accounts can
receive funds but cannot spend. COMPLETE installs only the accepted target and
charges only the reserve. Any failed operation leaves its input state unchanged.

Ledger state starts from explicitly trusted, verified genesis. Local height and
operation order are supplied by the host; no wall clock, network or secret store
is read by the reducer. These library transitions do not establish distributed
finality. The independent Python reference is maintained separately as local
research tooling; it is outside the Rust SDK dependency graph.

### Execute and replay locally

The demo writes two synthetic scenarios, their binary journals and JSON results
to a new output directory. Normal recovery ends with balances **944 / 999,048**
and fees **8**. Spending 950 before the freeze leaves balances **44 / 999,949**
and fees **7** after recovery. All fixture keys and anchors are public test data.

The CLI accepts an explicit trusted genesis digest on every local command:

```text
aevotum local create <log> <bootstrap.cbor> <genesis-witnesses.cbor> <trusted-genesis-hex>
aevotum local submit <log> <intent.cbor> <witnesses.cbor> <trusted-genesis-hex>
aevotum local advance <log> <height> <trusted-genesis-hex>
aevotum local show|replay <log> <trusted-genesis-hex>
aevotum local run <steps.txt> <new-log> <trusted-genesis-hex>
```

Run these through `python3 scripts/dev.py cargo run --locked -p aevotum-cli --`
in place of `aevotum`. `run` reads an ASCII manifest containing `height <u128>`
and `apply <intent-file> <witness-file>` lines; its directory supplies
`bootstrap.cbor`, `genesis-witnesses.cbor` and the referenced files. Paths stay
inside that directory. The manifest is limited to 128 KiB and 1,024 events.

Caller order is preserved within each explicit height. Every submitted attempt
reserves bytes, one operation and signature slots against **4 MiB / 64 / 1,024**
per height, including protocol failures. Over-budget attempts are recorded;
their counters saturate at the limits without executing the reducer. Only a
successful height increase resets the counters. These are admission reservations,
not measurements of physical I/O or actual cryptographic calls. Oversized inputs
retain only a bounded prefix containing an overflow byte and always fail.

The node's `LocalExecutor` commits ledger state, budget and receipt together in
`MemoryStore`. Journals retain input bytes, results, state digests and an ordered
event hash chain. `show` and `replay` fully reverify genesis and every event before
returning a state; neither trusts saved success flags. Limits are 64 MiB and
1,024 events per journal. The CLI uses a writer lock and atomic file replacement;
database persistence and crash recovery remain separate work.

`submit` and `advance` return exit code **3** for a recorded rejection, **0** for
acceptance, and **2** for adapter/store errors. `run` returns 0 when it writes the
complete journal, which may contain rejected operations. All results say
`execution_profile=local`. A self-consistent history needs an external expected
endpoint to establish freshness; local replay establishes no distributed finality.

### Verify an offline evidence bundle

`local-replay-v1` packages a complete local journal with its protocol, chain,
registry, genesis and initial-state commitments. It permits at most 1,024 events
and 64 MiB of journal data plus a fixed 243-byte envelope. The verifier parses
bounded inputs, verifies genesis and its proofs of possession, re-executes every
event, and compares the complete history to the caller's expected endpoint.

```text
aevotum evidence export <log> <new-bundle> <trusted-genesis-hex>
aevotum evidence verify <bundle> <trusted-genesis-hex> <count:height:execution-digest>
```

Verification requires **both** external inputs. Obtain the genesis anchor and
expected endpoint from your trusted local record or another trusted channel.
The exporter prints the endpoint of its verified source journal for the producer
to record. A recipient who copies an endpoint from an untrusted bundle has not
established that the history matches the intended record.

The report separately tracks format, trust anchor, genesis, signatures,
authorization, replay, completeness and endpoint checks. Successful reports give
`as_of_height`, the terminal state and execution digests, and counts of accepted
and rejected operations. Signature and authorization checks cover genesis and
accepted operations; rejected requests must reproduce their recorded rejection.
Failures include a stage, code and optional event index, with no partial state.
The verifier exits 0 on success and 2 on failure. File and command-line errors
are reported on stderr.

An older complete bundle can pass against its historical endpoint. A shortened
history fails against a later expected event count, even at the same height;
a self-consistent alternative history fails the expected execution digest.
Reports always say `execution_profile=local`, `latest_state=not_established` and
`distributed_finality=not_applicable`. Evidence includes the complete history,
so its size and verification work grow with that history.

The default SDK exposes this verifier through `aevotum_sdk::evidence`, with no
node, filesystem or network dependency. See the [SDK evidence example](crates/sdk/README.md#offline-evidence).
A local acceptance run verified nine histories up to 1,024 events in fresh
processes with network access denied, compared all bundle bytes and reports to
independent Python, and rejected 33 altered or incomplete bundles. Signature
providers remain shared; this does not establish a second cryptographic implementation.

### N0 Preview reports

Run `python3 scripts/preview_reports.py --output .local/n0-preview` to reproduce
six public examples. Compare `matched.json` and `mismatched.json`. Both identify
the same input bytes and trusted genesis. An external endpoint at height 31
verifies the recovery. Changing the expected height to 32 yields
`endpoint/ENDPOINT_MISMATCH` and a null verified height.

```text
aevotum evidence report <bundle> <trusted-genesis-hex> <count:height:execution-digest>
aevotum evidence report-schema
```

`verification-report-v1` identifies the bounded input, the caller's anchor and
expected endpoint, eight verification checks and their outcome. A successful
report includes the as-of height and terminal state commitments. A rejection
gives a stage, code, optional event index and cause. Heights and counts are
decimal strings. Offline freshness is `unknown`, and the execution profile is
`local`. The SDK exposes the same report through its default `verify` feature.
See the [machine-readable schema](crates/evidence/schema/verification-report-v1.json),
[consumer fixtures](crates/evidence/tests/fixtures/reports/README.md) and
[SDK guide](crates/sdk/README.md#versioned-verificationreport).

### Inspect local security observations

Scan a source checkout and its resolved Cargo or npm dependencies directly. The reusable GitHub Action produces a CycloneDX CBOM and can upload it to the workflow run. The report identifies observed algorithms, source locations, package versions and dependency edges. [Scanner and Action guide](crates/scanner/README.md) · [CNSA 2.0 application parameters](crates/sdk/README.md#cnsa-20-application-parameters)

```sh
aevotum scan repository . --spec-version 1.6 > repository.cdx.json
```

The read-only Scanner accepts public Aevotum manifest declarations and state
reconstructed from `local-replay-v1` evidence. Every scan requires an explicit
observation height and source identifier. Evidence mode requires the G8 trusted
genesis and expected endpoint; its policies come from the verified state.
Custody and target-environment capabilities remain separately labeled declarations.

```text
aevotum scan manifest <manifest.json> <new-directory>
aevotum scan evidence <manifest.json> <bundle> <genesis> <endpoint> <new-directory>
aevotum scan diff <old-inventory.json> <new-inventory.json> <new-directory>
```

| Rule | Observation |
|---|---|
| `SINGLE-FAMILY` | A sufficient participant subset depends on one algorithm family; every member's AND requirements remain intact. |
| `RECOVERY-MISSING` | Recovery is explicitly declared absent. Omitted or unknown configuration remains `unknown`. |
| `RECOVERY-COLOCATED` | Payment and recovery keys share a declared device, backup or seed-group label, including across different algorithms. |
| `SUITE-UNAVAILABLE` | A required suite is missing from the target environment's declared complete capabilities. |

Findings distinguish `observed`, `not_observed_in_scope` and `unknown`, with
scoped evidence and suggested actions. Different keys or algorithms do not
establish independent custody. Unrecognized suite families remain unknown
observations and never enable a new authorization algorithm.

The manifest limit is 256 KiB and 64 subjects, with bounded nesting, nodes,
strings and per-policy components. The importer rejects duplicate keys, unknown
fields and secret fields. Secret-key detection handles JSON escapes and common
case/separator variants before reading the value; errors contain only a fixed
code and safe field location. Public labels must contain public metadata only.
See the [synthetic manifests](crates/scanner/tests/fixtures/README.md).

Each successful scan writes `inventory.json`, `report.md` and `metadata.json`
to a new directory. Inventory bytes and their SHA3-384 digest are deterministic;
generation time appears only in display metadata. Input digests, observation
height, policy source and coverage remain explicit. Rejected inputs create no
reports, and existing directories are preserved.

Diff checks both inventories, recomputes findings, and reports added, removed
and changed observations plus source/height changes. Removing an object from
scope is not a remediation claim. Imported reports' source claims are not
reauthenticated by comparison; retain the original evidence for that check.
The Scanner evaluates policy definitions and never authorizes an operation or
claims an externally latest state. It has no RPC or recursive directory collector,
and remains outside the default SDK dependency graph.

### Sign a recovery offline

The Vault CLI on Unix gives each algorithm key its own encrypted backup. The
coordinator exports the complete canonical intent, target key proofs and local
evidence. Each signer supplies a trusted genesis digest and expected endpoint,
reviews the decoded target, epoch, fees and key fingerprints, and confirms the
full request ID on a controlling terminal. Password entry disables echo.

For N0 recovery, two distinct members each return their ML-DSA-65 and
SLH-DSA-SHA2-192s signatures. The coordinator assembles the responses, checks
the transition against the reviewed snapshot, and submits the intent and
witnesses to the current ledger. The public demo exercises fresh registration,
encrypted backup restoration in new processes, completion after 20 local
heights, payment under the new authority and offline evidence verification.
It automates operator input on one machine. Follow the [Vault CLI guide](crates/vault/README.md)
for the manual file exchange and the Argon2id import limits.

### Run the integrated recovery

```bash
python3 scripts/demo_recovery.py --output .local/integrated-recovery
```

At local height 10 the Scanner finds a single-family payment policy in an
authenticated account history. The SDK takes the selected subject, proposed
recovery, target proofs, trusted genesis and producer-recorded endpoint. It checks
the current authorization reference and all seven target proofs before handing
the exact canonical bytes to Vault. Two logical members on one Unix host restore
their key backups in separate processes, review the request and sign via the
normal terminal prompts. N0 accepts the recovery, completes it at height 30 and
accepts a payment under the new authority at 31. Rust replays the final evidence
in a fresh process. The demo drives the prompts with a pseudoterminal.

Look in `scan-before/report/inventory.json` for the observation,
`sdk-begin.cbor` for the signer input and `vault/` for the public responses.
Each directory in `histories/` contains its producer-recorded `context.json`,
journal, bundle and Rust report. `results.json` links the handoffs and records
the expected stage and code for each control. The synthetic payment key can
authorize an ordinary spend. Its signature alone cannot authorize recovery.
The two orderings in `pay-first` and `begin-first` use the same signed operations.
The cases also cover mixed members, wrong signature domain, replays, an
incorrect genesis, an older bundle, a stale checkpoint and a substituted receipt.

The default SDK's [recovery preparation example](crates/sdk/examples/prepare_recovery.rs)
needs only `verify`. The control generator runs as a separate test example.
For a release-mode measurement on fixed public fixture keys and canonical bytes,
run `python3 scripts/dev.py cargo run --release --locked -p aevotum-sdk --features signing --example signature_cost`.
It prints raw signing, verification and invalid-signature verification times
for each sample, in nanoseconds.

## Engineering for trust

- **Deterministic by construction.** Keep state transitions separate from clocks, network access, and storage adapters.
- **No silent downgrade.** Feature selection never relaxes a signature requirement or authorization rule.
- **Explicit trust.** Distinguish a valid signature, valid authority, a trusted history, and a fresh view of state.
- **Reproducible boundaries.** Test the default SDK profile, all 32 explicit feature combinations, disabled exports, and resolved dependencies from an external consumer.
- **Claims that follow evidence.** Keep implemented behavior, design targets, model checks, and proofs clearly identified.

A local TLA+/TLC recovery model checks payment isolation, frozen targets and
balances, monotonic authority, exact fees, supply conservation and participant
AND thresholds. The finite configuration has one recovering subject, one external
balance, three recovery members, three authority generations, two target choices,
12 balance units and heights 0–40. It retains fees of 1/2/3 and a 20-height delay.
TLC reports 776,643 distinct states with an empty search queue. Injected shared-nonce
and cross-member signature-stitching bugs produce counterexamples; corresponding
Rust regressions use real signatures. Model inputs and run evidence remain local
research material. This is bounded model validation; cryptographic security,
Rust refinement, unbounded liveness and distributed finality require separate evidence.

A local Python reference independently implements canonical decoding, identifiers,
authorization and ledger transitions. Rust/Python comparisons cover 335 frozen
semantic cases, 86 additional encoding boundaries and ten sequences replayed from
trusted genesis, including three authority generations. Another 55 frozen vectors
check the signature bridge. This is **shared-provider validation**: Python builds
the messages and evaluates policy and state; the narrow raw-signature interface
uses the same RustCrypto providers. Four injected faults produce reduced
counterexamples, and the corrected interpreter agrees with Rust. The public
[`replay_probe` example](crates/sdk/README.md#diagnostic-replay) provides bounded
Rust diagnostics for comparison. Reference sources and research evidence stay local.

The local-execution comparison adds ten scenarios with 169 events, including
all three budget boundaries, failed attempts, both same-height operation orders
and u64 height limits. Fresh processes produce identical output, and independent
Python replay reconstructs identical journal bytes. Eleven altered journals and
a wrong trust anchor fail; two injected budget-accounting faults produce saved
counterexamples. The signature-provider boundary remains shared. Host budgets,
storage capacity and journal commits are outside the existing TLC model.

Contributions that sharpen these foundations are especially valuable: strict encoding, adversarial test cases, cryptographic interoperability, small and reviewable APIs, and independent verification. See [Contributing](CONTRIBUTING.md).

## License

Aevotum is licensed under the **[Apache License, Version 2.0](LICENSE)**. You can use, modify, and integrate the software into commercial and open-source applications under its terms. See [NOTICE](NOTICE) for attribution.

All workspace crates use `Apache-2.0`. Third-party dependencies retain their own licenses. The dependency policy in [deny.toml](deny.toml) runs locally and in CI with a pinned `cargo-deny` version; it checks all features, development and build dependencies, and target-specific dependencies. Run it independently with `python3 scripts/check_licenses.py`.

<details>
<summary><strong>Inside the workspace</strong></summary>

| Crate | Responsibility |
|---|---|
| `aevotum-sdk` | Public facade and optional feature wiring |
| `aevotum-core` | Shared types, encoding, and domain separation |
| `aevotum-crypto` | Cryptographic provider boundary |
| `aevotum-policy` | Authorization policies and deterministic transitions |
| `aevotum-evidence` | Verification material and historical evidence |
| `aevotum-vault` | Offline signing and custody adapters |
| `aevotum-scanner` | Read-only cryptographic inventory |
| `aevotum-node` | Execution and storage adapters |
| `aevotum-cli` | Developer-facing command line |

</details>

<details>
<summary><strong>A vow across time</strong></summary>

Aevotum brings together the ideas of an age and a vow. Its inspiration comes from *Puella Magi Madoka Magica*: wishes, the weight of a promise, and choices carried across time.

The emblem joins an **A**, a looping hourglass, an orbital arc, and a small wish-star. Violet gives it depth, rose carries the promise, and gold marks the point where intent becomes a commitment.

[SVG and PNG logo assets](assets/brand/README.md) are included for light and dark backgrounds.

</details>

---

<div align="center">
  <strong>Vows across time. Trust across generations.</strong><br />
  <sub>AEVOTUM</sub>
</div>
