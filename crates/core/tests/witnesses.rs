use aevotum_core::*;

fn witness(suite: Suite, id: u8) -> Witness {
    Witness {
        role: AuthorityPurpose::Recovery,
        participant_id: [id; 32],
        suite,
        key_id: KeyId::from_bytes([id; 48]),
        signature: vec![0; suite.signature_bytes()],
    }
}

#[test]
fn witness_envelope_is_bounded_and_canonical_without_claiming_validity() {
    // PUBLIC SYNTHETIC zero signatures test encoding only.
    let set = WitnessSet {
        authorization: (0..8).map(|i| witness(Suite::SlhDsaSha2_192s, i)).collect(),
        key_pop: vec![witness(Suite::MlDsa65, 20)],
    };
    let bytes = encode_witnesses(&set).unwrap();
    assert!(bytes.len() > MAX_INTENT_BYTES);
    assert_eq!(decode_witnesses(&bytes), Ok(set));
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        decode_witnesses(&trailing),
        Err(Error::NoncanonicalEncoding)
    );
    assert_eq!(
        decode_witnesses(&bytes[..bytes.len() - 1]),
        Err(Error::MalformedEncoding)
    );
    assert_eq!(
        decode_witnesses(&[0xa3, 0, 0x80, 1, 0x80, 2, 0x80]),
        Err(Error::MalformedEncoding)
    );
    assert_eq!(
        decode_witnesses(&[0xa2, 0, 0x80, 0, 0x80]),
        Err(Error::MalformedEncoding)
    );
    assert_eq!(
        decode_witnesses(&vec![0; MAX_OPERATION_BYTES + 1]),
        Err(Error::ResourceLimit)
    );
}

#[test]
fn witnesses_reject_duplicate_components_order_lengths_and_unknown_suites() {
    let a = witness(Suite::MlDsa65, 1);
    let b = witness(Suite::MlDsa65, 2);
    for (items, error) in [
        (
            vec![a.clone(), b.clone(), a.clone()],
            Error::DuplicateWitness,
        ),
        (vec![b, a.clone()], Error::NoncanonicalEncoding),
        (vec![a.clone(); 49], Error::ResourceLimit),
    ] {
        assert_eq!(
            encode_witnesses(&WitnessSet {
                authorization: items,
                key_pop: vec![]
            }),
            Err(error)
        );
    }
    let mut set = WitnessSet {
        authorization: vec![a],
        key_pop: vec![],
    };
    let mut bytes = encode_witnesses(&set).unwrap();
    // {0:[{0:role,1:bstr32,2:suite,...}],1:[]} uses suite at offset 42.
    assert_eq!(&bytes[41..43], &[2, 1]);
    bytes[42] = 3;
    assert_eq!(decode_witnesses(&bytes), Err(Error::UnknownSuite));
    set.authorization[0].signature.pop();
    assert_eq!(encode_witnesses(&set), Err(Error::InvalidSignatureLength));
}

#[test]
fn witness_role_overflow_is_malformed_before_domain_evaluation() {
    let raw = encode_witnesses(&WitnessSet {
        authorization: vec![witness(Suite::MlDsa65, 1)],
        key_pop: vec![],
    })
    .unwrap();
    assert_eq!(&raw[..6], &[0xa2, 0, 0x81, 0xa5, 0, 2]);
    for (replacement, expected) in [
        (vec![3], Error::WrongDomain),
        (vec![0x18, 255], Error::WrongDomain),
        (vec![0x19, 1, 0], Error::MalformedEncoding),
        (vec![0x1a, 0, 1, 0, 0], Error::MalformedEncoding),
    ] {
        let mut altered = raw.clone();
        altered.splice(5..6, replacement);
        assert_eq!(decode_witnesses(&altered), Err(expected));
    }
}
