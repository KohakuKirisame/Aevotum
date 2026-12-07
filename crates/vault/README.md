# Aevotum Vault CLI

Vault creates one encrypted file per algorithm key and exchanges public signing
requests and member responses. Its interactive adapter runs on Unix with a
controlling terminal. Build the release CLI with
`python3 scripts/dev.py cargo build --release --locked -p aevotum-cli`.
The commands below use the resulting `target/release/aevotum` as `aevotum`.

## Try the file exchange

```bash
python3 scripts/vault_demo.py --output .local/vault-demo
```

This synthetic exercise generates six independent recovery keys, registers three
dual-signature members, and creates encrypted backups. It discards the original
key files. Two fresh signers restore their own backups, confirm the request and
return their complete signatures. At height 30 the recovery completes. At height
31 the new payment key spends. The output directory holds public requests,
responses, the journal and the final evidence report. Temporary private material
is removed. The demo drives the real terminal prompts with a pseudoterminal on
one host.

## Generate, back up and restore a key

```text
aevotum vault keygen <chain-id> <genesis> <subject> <spend|recovery|agreement> <epoch> <participant> <suite> <new-key.avkey>
aevotum vault public <key.avkey> <new-public-key.bin>
aevotum vault backup <key.avkey> <new-backup.avkey>
aevotum vault import <backup.avkey> <new-restored-key.avkey>
```

Chain and participant IDs are 32 bytes in lowercase hex. Genesis and subject
IDs are 48 bytes in lowercase hex. Supply suite 1 for ML-DSA-65 and suite 2 for
SLH-DSA-SHA2-192s. Each key generation draws fresh OS entropy. Bind a key to
the intended subject, member, role and generation when provisioning it.
Registration and signing check these bindings against replayed state.

Both backup and import authenticate the source, reconstruct and check the public
key fingerprint, and re-encrypt using a new password, random salt and nonce.
All output paths must be new. Unix outputs have owner-only permissions. Restore
private input files with mode 0600 or 0400. Use a controlling terminal for
password entry and confirmation. A new password requires 12–1,024 UTF-8 bytes.
The password is read with echo disabled and is never passed in an argument.

The v1 file uses Argon2id version 19 to derive 32 bytes for AES-256-GCM. A fresh
16-byte salt and 12-byte nonce accompany each write. The GCM tag authenticates
the entire public header, including algorithms, cost parameters, account,
member, role, epoch and key ID. The header exposes these identifiers to a
holder of the encrypted file.

| Argon2id setting | Written by default | Accepted on import |
|---|---:|---:|
| Memory (KiB) | 65,536 | 32,768–131,072 |
| Passes | 3 | 2–6 |
| Lanes | 4 | 1–4 |

Memory must be a multiple of four times the lane count. The product of KiB and
passes is capped at 393,216. Import checks the header and the exact file length
before deriving a key. The ML and SLH files occupy 330 and 370 bytes respectively.
To measure complete unlocks on your device, run
`python3 scripts/dev.py cargo run --release --locked -p aevotum-vault --example kdf_cost`.

## Register target keys

Each holder receives a canonical CREATE or RECOVERY_BEGIN intent and a
local-replay-v1 snapshot. Obtain the genesis anchor and expected endpoint from
your trusted record. The endpoint syntax is `event-count:height:execution-digest`.

```text
aevotum vault prove <intent.cbor> <state.evidence> <genesis> <endpoint> <key.avkey> <new-component.pop>
aevotum vault merge-pops <new-target-pops.cbor> <component.pop>...
```

Review the target, role, generation, member and key fingerprint on the terminal,
then enter `PROVE` followed by a space and the full displayed proof ID. The proof
is bound to the operation, target and role. Collect one proof for every target
key. The recovery request verifies all these proofs before soliciting votes.

## Review and sign

```text
aevotum vault request <intent.cbor> <target-pops.cbor> <state.evidence> <genesis> <endpoint> <new-request.avreq>
aevotum vault inspect <request.avreq> <genesis> <endpoint>
aevotum vault sign <request.avreq> <genesis> <endpoint> <new-response.avsig> <member-ml.avkey> <member-slh.avkey>
aevotum vault assemble <request.avreq> <genesis> <endpoint> <new-witnesses.cbor> <first.avsig> <second.avsig>
aevotum local submit <log> <intent.cbor> <witnesses.cbor> <genesis>
```

Transfer the request to each signer. Verify its chain, trusted endpoint, subject,
purpose, authority epoch and sequence, target key fingerprints, fees, validity
and recovery terms against the intended operation. The signer recomputes these
fields, checks the complete key set for the selected member and asks for
`SIGN` followed by a space and the full request ID. Each signature covers the
complete canonical N0 intent. The response carries the request ID for matching
exchange files. SPEND uses its payment member's required keys and an empty
canonical WitnessSet for target proofs.

Return the public response files to the coordinator. Assembly verifies both
components of each recovery member, distinct votes, target proofs, accounting
and height budget at the supplied endpoint. Submit the same intent and the new
witness file to the current journal. Local submission rechecks current state.
At the accepted ready height, advance the journal, submit the bound
RECOVERY_COMPLETE intent with an empty WitnessSet, and export the resulting
history using `evidence export`. A historical review reports the state as of its
explicit endpoint. Physical isolation of signers and backup media depends on
their deployment.

Vault uses `aevotum-sdk` with `verify` and `signing`. Encryption, terminal access
and secret storage are application dependencies. The offline verification SDK
can verify the resulting local evidence on its own.

## Two-party agreements

The `agreements` feature supports encrypted document delivery, reviewed business signatures, fee sponsorship, policy enrollment and rotation approvals. The local custody adapter checks the subject, purpose, epoch, participant and public key for every selected component. [Agreement workflow](../sdk/AGREEMENTS.md) · [Desktop signing and recovery](../../apps/vault-desktop/README.md#sign-and-recover-offline)
