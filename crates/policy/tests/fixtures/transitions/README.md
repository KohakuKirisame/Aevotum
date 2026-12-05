# Public synthetic transition inputs

These are reproducible software regression inputs with public, predictable test
keys. They never represent real assets or identities. Only messages and real
signatures are stored; all test seeds are explicitly public in the generators.

The initial and first recovery generation reuse the parent fixture definitions.
Generation two uses fresh synthetic seed labels 211–217. Recovery signatures
contain two complete participants; PoPs cover all target keys. Separate validly
signed inputs exercise replay, counter overflow, a conflicting recovery target,
and signatures made by attacker-owned keys under registered member labels.

Regenerate into an empty directory:

    python3 scripts/dev.py cargo run --release --locked -p aevotum-sdk \
      --features signing --example generate_transition_fixtures -- /tmp/aevotum-transitions

Counter-limit tests inject total-supply-preserving boundary states inside the
private unit-test module. They are labeled separately from histories reachable
through checked genesis and transitions. Production state has no such constructor.
