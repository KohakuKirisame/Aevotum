# Two-party agreements

Two parties can approve an exact document and its ordered attachments, register an amendment, and verify an earlier round after a key change. Use the Rust checkout with the `agreements` feature, or the signing and recovery window in Vault Desktop 0.4.0. The M3 source release introduced this feature in `0.1.0-preview.4`. The published preview.3 language kits cover their existing N0 interfaces.

## Run the public example

Use a fresh output directory and the repository's pinned toolchain.

```sh
python3 scripts/bootstrap.py
python3 scripts/check_agreements.py --output .local/agreements
```

The example opens two registered N0 subjects, gives them separate business keys and funds a local account. It exchanges responses between three processes, including independent consent from the fee payer. On Unix the signers use the normal Vault CLI through controlling terminals with password echo disabled. A standalone Rust consumer runs outside the workspace with only the `agreements` feature. All keys and passwords in this example are synthetic.

`verification.json` contains the results. In `inputs/`, `original-report.json` shows round one signed at epoch zero and verified after the first party moved to epoch one. `revision-report.json` shows round two linked to the confirmed digest of round one. `e5.json` compares the document commitment, a package of static signatures, and a complete authorized history. The ordinary commitment archive checks a locally recorded receipt against an independently saved pin. The static package checks the actual party signatures against its supplied policies. Only replay checks their authority at inclusion. Each measurement records the bytes and verification time for its own operation.

## Use the SDK

```toml
[dependencies]
aevotum-sdk = { path = "../Aevotum/crates/sdk", default-features = false, features = ["agreements"] }
```

```rust
use aevotum_sdk::{agreements::{self, Opening, Trust}, core::Digest};

fn verify_round(history: &[u8], trust: Trust, record: Digest, documents: &Opening)
    -> Result<String, agreements::Failure>
{
    let checked = agreements::verify(history, trust)?;
    Ok(checked.report(record, Some(documents))?.to_json())
}
```

Obtain the trusted agreement genesis and expected endpoint from an independently saved record. An endpoint consists of the event count, local height and execution digest. The agreement genesis pins a previously verified N0 endpoint, including its registry, accounts and balances. It also pins the application namespace and initial business policies. Each business key proves possession, and the two subjects use distinct business keys. Operators are responsible for authenticating this initial assignment to real organizations.

The verifier replays the entire ordered application history. A matched opening and accepted history yield `outcome=verified`. A missing opening yields `incomplete`; a different document yields `rejected`. The report retains the verified signing epoch, current epoch, confirmed digest, local inclusion height and latest round at the supplied endpoint. Document validity, signatures, historical technical authority, wall-clock time and civil identity are separate fields or scopes. A static signature result alone establishes the primitive signature over the supplied bytes.

## Prepare, sign and register

1. Freeze the exact bytes of the main file and each attachment. Give each a unique logical name and media type. Supply a fresh 32-byte random blind for every document version. The Vault's `seal` command generates it and encrypts the opening with Argon2id and AES-256-GCM. Deliver the private file and password to authorized recipients separately.
2. Use `State::propose` on a verified history. It fills current authorization references and the previous confirmed digest. Round one starts at 1. `export_request` binds the canonical proposal to the evidence the signers must review.
3. Each participant selects their own eligible encrypted keys, verifies the private opening and reviews the same request. The parties sign in the `AGREEMENT_SIGN` domain. A separate `FEE_SPONSOR` response authorizes the named payer, its payment nonce and exactly one N0 test unit. A member requiring two algorithms supplies both components.
4. Collect the responses and append the event. The shared policy engine checks distinct participants and their thresholds for each party. On success the two application nonces, the sponsor's payment nonce, its balance and the fee pool change atomically. Save the returned checkpoint independently of the new history.

```text
aevotum agreement seal PRIVATE.agdoc NAME MIME FILE [NAME MIME FILE ...]
aevotum agreement propose HISTORY ANCHOR END AGREEMENT_ID ROLE_A SUBJECT_A ROLE_B SUBJECT_B PAYER EXPIRY PRIVATE.agdoc OUT.agreq
aevotum agreement review REQUEST.agreq ANCHOR END PRIVATE.agdoc
aevotum agreement sign REQUEST.agreq ANCHOR END PRIVATE.agdoc party SUBJECT OUT.agsig KEY.avkey [SECOND.avkey]
aevotum agreement sign REQUEST.agreq ANCHOR END PRIVATE.agdoc sponsor PAYER OUT.agsig KEY.avkey
aevotum agreement register REQUEST.agreq ANCHOR END OUT.agledger RESPONSE.agsig [...]
aevotum agreement verify HISTORY.agledger ANCHOR END CONFIRMED_RECORD PRIVATE.agdoc
```

The coordinating organization supplies numeric role IDs. Subject IDs and digests use 96 lowercase hex characters, and namespace and agreement IDs use 64. Use an independently generated agreement ID for a new agreement. Confirming a revision requires the next round and the previous confirmed digest. Local replay covers the selected history through its checkpoint; technical verification supplies neither a legal mandate nor distributed finality.

## Enrollment and key changes

An application can construct a canonical `Genesis` from its independent N0 checkpoint and its two business policies. The `enroll-proof` and `initialize` commands check key possession and the pinned setup. Before generating business keys, run `aevotum agreement key-scope N0_GENESIS NAMESPACE`. Use the result as the scope field of `aevotum vault keygen` with role `agreement`. It binds the key package to the N0 genesis and application namespace before the public key enters the roster. Every approval also checks its subject, epoch, member and independently authenticated agreement genesis. Existing N0 spending and cold recovery packages bind to the N0 genesis.

Use `Rotation` to replace an existing business policy. The old business policy, current cold recovery quorum and every new key supply separate approvals. The local reducer advances the shared epoch and business nonce while retaining the recovery root. Responses collected under an older reference become stale. Earlier records still replay under their original policies. The source checkout provides these file operations:

```text
aevotum agreement enroll-proof CONFIG ANCHOR BASE.evidence KEY.avkey OUT.agproof
aevotum agreement initialize CONFIG ANCHOR BASE.evidence OUT.agledger PROOF.agproof [...]
aevotum agreement rotate-vote HISTORY ANCHOR END ROTATION old|cold|new KEY.avkey OUT.agvote
aevotum agreement rotate HISTORY ANCHOR END ROTATION OUT.agledger VOTE.agvote [...]
```

`agreement-replay-v1` admits explicit heights, N0 payments, agreement records and business policy rotations. The existing N0 account-recovery flow has its own `local-replay-v1` history and frozen target. Custody stores and password prompts belong to adapters. The verification SDK has no dependency on Vault, the CLI, a node or a network transport.

Each history admits at most 64 application events and 80 MiB including the embedded N0 evidence. An event admits at most 1 MiB and 48 signature components. A private opening admits up to 16 files and 16 MiB of file contents. Chain context, exact bytes, counted members, epochs and sequence numbers are checked before confirmation.
