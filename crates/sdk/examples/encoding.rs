//! Synthetic format-only example. The IDs are not authenticated ledger state.
use aevotum_sdk::core::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let subject = SubjectId::from_bytes([1; 48]);
    let intent = Intent {
        protocol_version: 1,
        purpose: Purpose::Spend,
        context: ChainContext {
            chain_id: [3; 32],
            genesis_digest: Digest::from_bytes([4; 48]),
            registry_version: 1,
            registry_digest: registry_digest()?,
        },
        authorization_refs: vec![AuthorizationRef {
            subject_id: subject,
            purpose: AuthorityPurpose::Spend,
            auth_epoch: 0,
            sequence_kind: SequenceKind::SpendNonce,
            sequence: 0,
            policy_digest: Digest::from_bytes([5; 48]),
        }],
        valid_from_height: 0,
        expires_at_height: u64::MAX,
        fee_payer: Some(subject),
        exact_fee: 1,
        payload: Payload::Spend(Spend {
            from_subject: subject,
            to_subject: SubjectId::from_bytes([2; 48]),
            asset_id: 0,
            amount: 100,
        }),
    };
    let message = encode_intent(&intent)?;
    assert_eq!(decode_intent(message.as_bytes())?.intent(), &intent);
    println!("scope=canonical_encoding_only");
    println!("intent_id={}", message.id());
    println!("{}", message.to_diagnostic_json()?);
    Ok(())
}
