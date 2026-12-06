//! Measure a complete synthetic ML-DSA key-file unlock on this device.
use aevotum_vault::{
    core::*,
    keystore::{Binding, BoundKey, Cost, LockedKey},
};
use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let binding = Binding {
        chain_id: [0; 32],
        genesis: Digest::from_bytes([0; 48]),
        subject: SubjectId::from_bytes([0; 48]),
        role: AuthorityPurpose::Spend,
        epoch: 0,
        participant: [1; 32],
    };
    let key = BoundKey::generate(binding, Suite::MlDsa65)?;
    // Public, non-secret measurement input; this example never persists a key.
    let password = b"public calibration input";
    for cost in [
        Cost {
            memory_kib: 32768,
            passes: 2,
            lanes: 1,
        },
        Cost::DEFAULT,
        Cost {
            memory_kib: 131072,
            passes: 3,
            lanes: 4,
        },
    ] {
        let bytes = key.seal_with_cost(password, cost)?;
        let locked = LockedKey::parse(&bytes)?;
        drop(locked.unlock(password)?);
        let mut samples = [0u128; 3];
        for elapsed in &mut samples {
            let start = Instant::now();
            let imported = locked.unlock(password)?;
            assert_eq!(imported.id(), key.id());
            *elapsed = start.elapsed().as_micros();
        }
        println!(
            "{{\"memory_kib\":{},\"passes\":{},\"lanes\":{},\"unlock_us\":{:?}}}",
            cost.memory_kib, cost.passes, cost.lanes, samples
        );
    }
    Ok(())
}
