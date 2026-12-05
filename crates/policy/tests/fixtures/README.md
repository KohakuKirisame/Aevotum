# Public synthetic policy regression inputs

These are reproducible software test inputs, with **public, predictable test
seeds**. Never use these keys for assets, identities, or secrets. Only public
messages, public keys and signatures are stored here.

Regenerate into an empty directory and compare its files with this directory:

```bash
python3 scripts/dev.py cargo run --release --locked -p aevotum-sdk \
  --features signing --example generate_policy_fixtures -- /tmp/aevotum-policy-fixtures
```

The generator defines the exact seed recipe and messages. The committed lockfile
pins RustCrypto ML-DSA-65 and SLH-DSA-SHA2-192s. The current and target recovery
groups each have three distinct participants, each requiring both algorithms.
The initial and next generations use different test keys. Bootstrap and CREATE
share synthetic key material across two subjects to test subject binding.

The baseline BEGIN includes all three complete recovery witnesses; tests also
select each 2-of-3 subset. The target PoPs always cover every target key. Separate
PoP signatures intentionally bind a wrong operation, target, key, role, subject,
chain context, or signature domain. `payment-for-begin.bin` is signed by a
payment key and must never satisfy recovery authority.

These are local implementation regressions. Independent policy interpretation,
ledger execution and formal proofs have separate acceptance gates.
