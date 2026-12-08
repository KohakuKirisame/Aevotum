# aevotum-sdk

**Embed post-quantum recovery and portable evidence in an existing application.**

The lightweight Rust facade for Aevotum's shared authorization components. The current preview provides canonical encoding, domain-separated identifiers, real ML-DSA-65 / SLH-DSA-SHA2-192s signatures, N0 authorization and deterministic ledger transitions. Shared local execution rules add attempt budgets, event receipts and journal encoding. Offline evidence verifies complete local histories against explicit external trust and endpoints. The optional client interface anchors a commitment in a host-selected transparency log, centralized service or public blockchain.

[SDK usage guide](https://aevotum.dev/sdk/) · [中文接入指南](https://aevotum.dev/zh/sdk/) · [crates.io](https://crates.io/crates/aevotum-sdk)

The M3 source checkout adds agreement construction, fee sponsorship and historical record verification. The M3 release first shipped this feature in source package 0.1.0-preview.4. The registry installation below refers to the published N0 and external-checkpoint release. [Two-party agreement API](AGREEMENTS.md)

## Add it to an application

Add the exact preview version to your application manifest.

```toml
[dependencies]
aevotum-sdk = { version = "=0.1.0-preview.3", features = ["client"] }
```

A working metadata example:

```rust
use aevotum_sdk::{IMPLEMENTATION_STAGE, SDK_VERSION};

fn main() {
    println!("Aevotum SDK {SDK_VERSION}; stage: {IMPLEMENTATION_STAGE}");
}
```

## N1 state and receipt proofs

The source SDK 0.1.0-preview.5 exposes `aevotum_sdk::client::n1` with the opt-in `client` feature. Independently authenticate a CometBFT header using the pinned research genesis or a trusted checkpoint. For application state at height H, give `n1::verify` the header height H+1, the authenticated AppHash, H, the exact typed query and the bounded proof bytes. It returns the authenticated leaf bytes or a proved absence. `n1::account::Account::decode` reads balance, reserved fees, authorization epoch and sequence numbers. Before/after account queries authenticate an operation receipt before opening its intermediate state root. [Four-validator network and client commands](../../network/n1/README.md)

## External checkpoint anchors

A wallet can bind a recovery account descriptor, a Sigstore pipeline can bind the verified artifact digest, and a model registry can bind an immutable release manifest covering weights, configuration and tokenizer. Supply the SHA-256 digest of the intended subject. The host chooses the external service or network, publisher and receipt policy. An anchor stores a 48-byte commitment. Recovery authorization and history replay run in the SDK.

```rust
use aevotum_sdk::{client::{CheckpointAnchor, ExternalCheckpoint, AnchorError}, evidence::{ReportInput, VerificationReport}};

fn verify_release<A: CheckpointAnchor>(
    checkpoint: &ExternalCheckpoint, bundle: &[u8], log: &A, receipt: &A::Receipt,
) -> Result<VerificationReport, AnchorError<A::Error>> {
    checkpoint.verify_with_anchor(ReportInput::Bytes(bundle), log, receipt)
}
```

Construct a checkpoint from independently selected subject and trust fields. Publish its `commitment()` via the host adapter. At verification, `resolve` must authenticate the receipt under the expected log or chain, author and inclusion policy. The SDK rejects a commitment mismatch before replay. Inspect the returned report's `outcome` for accepted or rejected evidence. Reports retain the local replay profile and explicit verification height. External asset recovery also requires the wallet or custody system to enforce the resulting authority.

[Language bindings, checkpoint format and host integration](https://github.com/KohakuKirisame/Aevotum/blob/sdk-v0.1.0-preview.3/packages/README.md)

## Choose a profile

| Selection | Public surface | Current behavior |
|---|---|---|
| No default or optional features | `core` and SDK metadata | Canonical encoding and SHA3-384 IDs through `aevotum-core`; no network or storage runtime |
| `verify` · default | `verify_signature`, `verify_intent_signature`, `CryptoError`, `policy`, `evidence` | Real signatures, authorization, registration and local ledger transitions; offline evidence replay against a trusted genesis and endpoint |
| `signing` | `signing` | Key generation, seed import/export, deterministic and randomized signing; excludes Vault storage |
| `agreements` | `agreements`, plus `verify` | Two-party signing policies, document commitments, revision registration and historical evidence |
| `client` | `client` | Checkpoint commitments and host-supplied anchor publication and lookup |
| `cnsa2` | `cnsa2` | ML-DSA-87 verification, ML-KEM-1024 key establishment and SHA-384. Add `signing` for ML-DSA-87 signing. |

All features can be combined. `agreements` enables `verify`; `signing` and `client` are independent opt-ins. The SDK dependency graph excludes the node, Vault application, Scanner, and CLI.

Features select APIs and dependencies. They never authorize skipping a required signature. A missing algorithm must yield an explicit unsupported result once those operations exist. Cargo combines features enabled through different dependency paths, so `default-features = false` is not a global permission boundary. [Cargo feature semantics](https://doc.rust-lang.org/cargo/reference/features.html)

## CNSA 2.0 application parameters

`core::registry::profile("cnsa2-parameters-v1")` selects ML-DSA-87 (FIPS 204), ML-KEM-1024 (FIPS 203) and SHA-384 (FIPS 180-4). The registry distinguishes signatures, KEMs and hashes. The N0 v1 ledger continues to replay historical authorizations with ML-DSA-65, SLH-DSA-SHA2-192s and SHA3-384.

```sh
cargo add aevotum-sdk@=0.1.0-preview.3 --features cnsa2,signing
```

Sign the application message with an explicit context using `cnsa2::SigningKey::sign_with_rng`. Verify with `cnsa2::verify_signature`. For key establishment, pass the recipient's authenticated encapsulation key and a caller-supplied CSPRNG to `cnsa2::encapsulate`. The recipient calls `DecapsulationKey::decapsulate`. FIPS 203 implicit rejection returns a replacement secret for an invalid, correctly sized ciphertext. The enclosing protocol supplies peer authentication, key confirmation, derivation and encryption. In a source checkout, run the complete workflow with `cargo run --locked -p aevotum-sdk --example cnsa2 --features cnsa2,signing`.

This Rust profile covers the indicated asymmetric and digest parameters. NSA lists AES-256 separately and restricts SHA3-384/512 to internal hardware integrity uses. High-assurance procurement also evaluates the cryptographic module and the deployed product. These software providers carry no Aevotum FIPS 140 validation or CNSA product approval. The existing WASM and native evidence bindings expose the N0 verifier. [NSA CNSA 2.0 FAQ, pp. 7–8](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF#page=7) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

## Inspect and validate

The `aevotum_sdk::core` module exposes `Intent`, its four payload variants,
`encode_intent`, `decode_intent`, `encode_policy`, and typed IDs. The encoding
entry points return `CanonicalIntent` with immutable `as_bytes()`, `intent()`
and `id()` accessors. `key_id`, `policy_digest`, `subject_id`,
`recovery_commitment`, `target_digest`, `registry_digest` and `genesis_digest`
use distinct SHA3-384 domains. `encode_key_pop` constructs a proof-of-possession
message for the signature provider.

A canonical message is format-checked, not authorized. The decoder rejects
unsupported versions, unknown fields and suites, duplicate fields,
nonminimal encoding, unordered sets and oversized inputs. It does not check
signatures, current balances, epochs or nonces. Policy authorization and pure ledger transitions are available separately
through `policy`.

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

The matrix uses an isolated consumer outside the workspace. It checks the default profile and all 32 explicit combinations, executes the encoding example, rejects disabled exports, and inspects resolved dependencies and provider features. Core regression tests cover format rejection, digest binding and synthetic known answers; signature and authorization validation remain separate.

The SDK composes shared implementations. Applications should not need to understand the internal crate layout to use the public entry point.

## Signatures and key material

`verify_signature(suite_id, public_key, full_message, context, signature)`
returns `Result<(), CryptoError>`. Suite 1 is ML-DSA-65; suite 2 is
SLH-DSA-SHA2-192s. It checks the raw standard encodings and pure-message
signature, without reading policy or ledger state. It is available with the
default `verify` feature even when `signing` is disabled.
`verify_intent_signature` takes a `CanonicalIntent` and fixes the N0 context.

With `signing`, use `signing::SecretKey::generate(suite, rng)` with a caller-owned
`TryCryptoRng`; the SDK never chooses an implicit random source. An application
can supply `getrandom::SysRng` (`getrandom` with its `sys_rng` feature).
`sign_with_rng` signs the full message with explicit context;
`sign_deterministic` is the standard optional deterministic variant.
`sign_intent_deterministic` fixes `AEVOTUM/N0/v1`, and
`sign_key_pop_deterministic` binds the key and uses `AEVOTUM/KEY_POP/v1`.

`from_seed` and `export_seed` use 32-byte ML-DSA seeds or 72-byte SLH-DSA seeds
(`SK.seed || SK.prf || PK.seed`, 24 bytes each). These are sensitive seed
formats, not expanded private keys. Keys and exported buffers have redacted
Debug output and zeroize owned secret data on drop; callers protect their own
copies. Every key-generation call must receive fresh, independently sourced
entropy. Files, passwords and backup management remain application concerns.

The raw verifier limits messages to 128 KiB and context to 255 bytes, checks
exact public-key/signature lengths, and rejects unknown suites before expensive
work. This preview uses RustCrypto `ml-dsa 0.1.2` and `slh-dsa 0.2.0`; those
providers report no independent audit. Native smoke tests cover a 2 MiB worker
stack on the development platform. The verify-only WebAssembly build uses a
4 MiB stack and runs both families in Node.js and Chromium. [WebAssembly guide](../sdk-wasm/README.md) · [TypeScript 0.1.0-preview.3 and compatibility contract](../../packages/sdk-js/README.md#compatibility-and-upgrades)
The SDK does not spawn worker threads on the caller's behalf.

To verify public binary inputs from another implementation:

```bash
python3 scripts/dev.py cargo run --locked -p aevotum-cli -- \
  crypto verify 1 public-key.bin message.bin context.bin signature.bin
```

The result is labeled `signature_primitive_only`. No authorization claim or
state update follows from a valid primitive signature. Public regression tests
and the external-consumer matrix exercise both suites and rejection paths;
the matrix also verifies that the default SDK excludes OS entropy adapters,
network/storage runtimes and product applications.

## Policy authorization and registration

The default `verify` feature exposes `policy::validate_policy`,
`policy::validate_configuration`, `policy::verify_genesis` and
`policy::verify_authorization`. No `signing` feature is needed to verify a
CREATE, SPEND or RECOVERY_BEGIN request. `validate_policy` checks a policy
definition; a successful authorization requires real witnesses.

Each participant must satisfy every required algorithm. Only distinct complete
participants count toward the threshold, and all submitted signatures must
verify even after enough participants have been counted. N0 recovery requires
2-of-3 participants, each with ML-DSA-65 AND SLH-DSA-SHA2-192s, a 20-block delay,
and keys separate from the payment policy. Registration and recovery targets
require fresh, operation-bound proofs for every target key, including all
three recovery participants.

`verify_authorization` takes a `VerificationContext`, an optional
`AuthoritySnapshot`, a `CanonicalIntent` and a `core::WitnessSet`. The context
contains the trusted chain/genesis/registry, current height, registered subjects
and remaining verification budget. The snapshot must come from an authenticated
or replayed source chosen by the caller. Imported state does not become trusted
because its fields parse. `verify_genesis` requires an explicit expected genesis
digest and verifies every bootstrap PoP; it does not initialize balances.

A successful call constructs an immutable `AuthorizedIntent`. Its `recheck`
method checks current context, validity, existence, policy, epoch and the
relevant nonce before execution. Recovery checks use `recovery_seq` independently
of payment nonce. Balance sufficiency, reserved fees and atomic next-state
construction are checked by `apply`. RECOVERY_COMPLETE uses the ledger's accepted
pending record through `apply`; the snapshot-only authorization API continues
to return `UNSUPPORTED_OPERATION` for completion.

Witness arrays are sorted by `(role, participant_id, suite, key_id)`. Use
`core::encode_witnesses` / `decode_witnesses` for the canonical envelope. At most
48 components and 1 MiB for intent plus witnesses are accepted. Duplicate,
unknown, incomplete and oversized witnesses fail before signature evaluation.
Errors expose stable `stage()` and `code()` values. Callers must reserve the full
reported signature cost across operations; the checker has no implicit ledger
or mutable budget.

Run the public synthetic example without a signing capability:

```bash
python3 scripts/dev.py cargo run --locked -p aevotum-sdk \
  --example authorization --no-default-features --features verify
```

The example has an explicit synthetic trust anchor and exercises complete and
incomplete double signatures, a bad extra component, registration PoPs and
stale-capability rejection. The external-consumer matrix runs this same example
under every configuration containing `verify` and checks the dependency graph.

## Pure local ledger transitions

Initialize `policy::LedgerState::from_genesis(&verified_genesis, &registry)` after
`verify_genesis` has checked the explicit trust anchor and every bootstrap PoP.
`Registry::n0_v1()` identifies the fixed two-suite registry. State fields are
private; `account`, `accounts`, `chain`, `height` and `fee_pool` provide immutable
views. There is no unchecked snapshot-import constructor.

`policy::apply(&state, &canonical, &witnesses, height, &registry)` returns a
`Transition` containing the complete `next_state`, intent ID and signature cost.
It reads current authorization on every call. `apply_encoded` first bounds and
decodes the intent and witness envelopes. On any failure, the input state stays
unchanged; the caller commits only a successful returned state.

CREATE installs a zero-balance account. SPEND charges 1 and increments only the
sender's payment nonce. BEGIN charges 2, reserves 3, consumes the independent
recovery sequence and locks the complete next-generation target. Pending
accounts accept incoming funds while rejecting outgoing payments and another
BEGIN. After 20 local heights, COMPLETE installs the stored target, consumes
only the reserved 3, increments the epoch, and preserves both monotonic
sequences. The supply invariant is balances + reserves + fee pool = 1,000,000.

Advance the host height with `advance_height(&state, to_height)`. The u128 input
allows explicit rejection above u64::MAX; repeated and decreasing heights also
fail. `apply` requires the supplied height to match that stored host height.
Completion can be relayed without signatures because its authority comes from
the previously accepted pending record. Changing its references, target or fee,
completing early, or completing twice fails atomically.

These are local library transitions. Under `verify`, `policy::execution` adds
pure `ExecutionState`, `Command`, `Submission`, `Budget` and `Receipt` APIs.
Construct execution state from `VerifiedGenesis` and an explicit registry;
`execute` returns a next state and receipt for the host to commit together.
Each height permits 4 MiB, 64 operation attempts and 1,024 signature slots.
Failed attempts keep their reservation; admission failures saturate the counters.
Only a successful explicit height increase resets them. No network, clock,
storage adapter or signer is needed by the reducer or default SDK.

`policy::local_log::decode` returns structurally checked **untrusted** journal
data. Re-execute its commands from explicitly trusted genesis and compare every
receipt and terminal summary before accepting its results. The separate
`aevotum-node` crate supplies `LocalExecutor` and `MemoryStore`; the CLI composes
node and SDK to write journals and replay them in new processes. The SDK has
no node dependency. See the [local execution guide](../../README.md#execute-and-replay-locally).

```bash
python3 scripts/dev.py cargo run --locked -p aevotum-sdk \
  --example transitions --no-default-features --features verify
```

The synthetic example exercises frozen-target recovery, incoming funds, early
and duplicate completion, old-key rejection and exact final balances. All SDK
profiles containing `verify` execute it in an external consumer.

## License

Licensed under the [Apache License, Version 2.0](../../LICENSE). See [NOTICE](../../NOTICE) for attribution. Third-party dependencies retain their respective licenses.

## Diagnostic replay

The `replay_probe` example uses the shared SDK to replay bounded test sequences.
It requires an explicit trusted genesis digest and emits one JSON line for genesis
and each subsequent result. Rejections include the unchanged state; accepted
operations include their intent ID and signature-check count. Integers remain
exact decimal strings. The diagnostic adapter has no signing requirement.

For the repository's **public synthetic fixtures**:

```bash
mkdir -p .local/replay-probe
cp -R crates/policy/tests/fixtures/. .local/replay-probe/
cat > .local/replay-probe/steps.txt <<'STEPS'
height 1
apply create.cbor create-witnesses.cbor
height 2
apply transitions/fund-1000.cbor transitions/fund-1000-witnesses.cbor
height 10
apply transitions/begin.cbor transitions/begin-witnesses.cbor
height 30
apply transitions/complete.cbor transitions/complete-witnesses.cbor
STEPS
python3 scripts/dev.py cargo run --locked -p aevotum-sdk \
  --no-default-features --features verify --example replay_probe -- \
  .local/replay-probe/steps.txt \
  23a499137752ee08769112a3bec5ebb5451079be32c5c24ce80ab9008ab3f10907d8db0714f270666bf8829f14a258a8
```

The manifest directory must contain `bootstrap.cbor` and
`genesis-witnesses.cbor`. The bootstrap carrier supplies its CREATE payload and
chain ID; the command-line anchor is checked against the independently recomputed
genesis configuration. Treat the displayed anchor and all fixture keys as public
test data.

The ASCII manifest accepts `height <u128>` and `apply <intent> <witnesses>` only,
with at most 128 steps and 16 KiB of text. File paths must remain inside its
directory, including after resolving symlinks. Binary reads and protocol work
are bounded before verification. Unknown commands and invalid transport input
exit with an error; protocol rejections are emitted as results so a test can
continue from the unchanged state.

This is a diagnostic adapter for local comparisons. Durable logs, per-height
aggregate admission, evidence bundles and network finality have separate
interfaces. The local Python reference shares only the raw signature provider;
its decoder, policy rules and transitions run independently of this example.

## Offline evidence

The default `verify` feature exposes `aevotum_sdk::evidence` without node, storage
or network dependencies. `verify(bytes, VerificationContext)` requires an explicit
trusted genesis digest and `ExpectedEndpoint { event_count, height, execution_digest }`.
The endpoint binds the ledger, budget and ordered event chain. Obtain it from the
record you intend to verify, independently of the received bundle.

```rust,ignore
use aevotum_sdk::evidence::{verify, VerificationContext};
// Both values come from the caller's trusted record.
let verified = verify(&bundle_bytes, VerificationContext {
    trusted_genesis,
    expected_endpoint,
})?;
let report = verified.report().to_json();
let historical_state = verified.state();
```

Run the complete, public synthetic example:

```bash
python3 scripts/dev.py cargo run --locked -p aevotum-sdk --example evidence
```

The example records a local endpoint before exporting and importing evidence,
checks the reconstructed state, and rejects a different expected height. The
external-consumer feature matrix executes it in every profile containing verify.

`export(journal_bytes, trusted_genesis)` fully verifies a local-log-v1 journal
and returns bundle bytes and the producer's endpoint. It never sets verification
trust implicitly. `local-replay-v1` supports complete genesis-based histories
only, with 1,024 events and a 64 MiB journal limit plus its fixed envelope.
`VerifiedEvidence` has no unchecked constructor. Success reports give the verified
`as_of_height`; failures expose a stable stage/code and no partial state.

A recorded rejection is a valid historical outcome when replay reproduces it.
The report's signature/authorization scope is genesis and accepted operations;
it does not label rejected signatures as valid. Every report marks latest state
as not established and distributed finality as not applicable. A self-consistent
old history requires its own historical endpoint; it fails against the expected
newer history. This API performs no fetching, decompression or wall-clock lookup.

## Versioned VerificationReport

```rust
use aevotum_sdk::evidence::{VerificationContext, VerificationReport};

fn report_json(bundle: &[u8], context: VerificationContext) -> String {
    VerificationReport::verify(bundle, context).to_json()
}
```

With `verify` enabled, `evidence::VERIFICATION_REPORT_SCHEMA` contains the exact
[JSON Schema](../evidence/schema/verification-report-v1.json) embedded in the
CLI. `VerificationReport::from_input` also handles a file adapter's admission
error and external context supplied as text. `checks()` returns each stage and
its typed status. Use `evidence::verify` for operations requiring checked state.

The 96-character lowercase `input_digest` is SHA3-384 of the ASCII domain
`AEVOTUM/REPORT_INPUT/v1`, one zero byte, and the complete admitted file.
`trusted_genesis` is the caller's genesis digest. The expected endpoint includes
an event count, height and execution digest from the caller's own record.
Unadmitted files have null input length and digest. Invalid external values
appear as null. A failed report exposes a structured reason; terminal values
are available only on success. A `not_evaluated` stage carries no positive
claim. Freshness remains `unknown` for every offline result.

The earlier `VerifiedEvidence::report()` and `evidence verify` interfaces
continue to emit `local-replay-report-v1`. Reproduce the portable positives and
negatives with `python3 scripts/preview_reports.py --output .local/n0-preview`.

## Read a verified local history

Call `aevotum_sdk::evidence::inspect(ReportInput::Bytes(bytes), genesis, endpoint)` with independently obtained trust inputs. The returned `report()` uses the frozen VerificationReport v1 schema. Its `history()` is available only after successful replay and endpoint comparison. A verified genesis-only history has zero events. Rejections return a diagnostic report and no history.

Each event exposes its actual local height, subject, receipt digest and the observed authority epoch before and after the operation. For rejected operations, `rejection()` gives the ledger stage and reason. To run a standalone verify-only consumer:

```sh
cargo run --release --locked -p aevotum-sdk --no-default-features --features verify \
  --example inspect_history -- BUNDLE TRUSTED_GENESIS EXPECTED_ENDPOINT
```

### Offline request review

With `verify`, pass the complete public `.avreq` bytes and an independently obtained `evidence::VerificationContext` to `aevotum_sdk::request::ReviewedRequest::open`. The SDK checks the envelope, reconstructs the canonical review from the verified state, and exposes the exchange ID, intent, policy and target proofs. The desktop and Vault CLI use this implementation. The `inspect_history` example accepts `request <file> <trusted-genesis> <expected-endpoint>` and prints the same review and request ID as the CLI.
