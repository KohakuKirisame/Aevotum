use super::*;
use std::fs;
use tempfile::tempdir;
fn inputs() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../policy/tests/fixtures")
}
fn tx(name: &str) -> Vec<u8> {
    let d = inputs();
    let intent = fs::read(d.join(format!("{name}.cbor"))).unwrap();
    let w = fs::read(d.join(format!("{name}-witnesses.cbor"))).unwrap();
    [(intent.len() as u32).to_be_bytes().as_slice(), &intent, &w].concat()
}
fn open(d: &Path) -> store::Store {
    let (g, id) = bootstrap(&inputs()).unwrap();
    store::Store::open(d, g, id).unwrap()
}
#[test]
fn finalized_work_is_invisible_until_commit_and_snapshot_restore_is_anchored() {
    let home = tempdir().unwrap();
    let mut app = open(home.path());
    let first = vec![tx("create"), tx("transitions/fund-1000")];
    let (root, codes) = app.finalize(1, first.clone()).unwrap();
    assert_eq!(codes, ["OK", "OK"]);
    assert_eq!(app.height(), 0);
    assert!(app.query(1, &Query::Meta).is_err());
    drop(app);
    let mut app = open(home.path());
    assert_eq!(app.height(), 0);
    assert_eq!(app.finalize(1, first).unwrap().0, root);
    app.commit().unwrap();
    let raw = app.snapshot();
    let restore = tempdir().unwrap();
    let mut fresh = open(restore.path());
    assert!(fresh.restore(&raw, 1, [9; 32]).is_err());
    assert!(fresh.restore(&raw, 2, root).is_err());
    let mut damaged = raw.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    assert!(fresh.restore(&damaged, 1, root).is_err());
    assert!(fresh.restore(&raw[..raw.len() - 1], 1, root).is_err());
    assert_eq!(fresh.height(), 0);
    fresh.restore(&raw, 1, root).unwrap();
    assert_eq!(fresh.height(), 1);
    assert!(fresh.restore(&raw, 1, root).is_err());
    assert_eq!(open(restore.path()).snapshot(), raw);
}
#[test]
fn conflicting_transfers_have_ordered_receipts_and_authenticated_intermediate_state() {
    let home = tempdir().unwrap();
    let mut app = open(home.path());
    app.finalize(1, vec![tx("create"), tx("transitions/fund-1000")])
        .unwrap();
    app.commit().unwrap();
    let subject =
        aevotum_sdk::core::decode_intent(&fs::read(inputs().join("create.cbor")).unwrap()).unwrap();
    let aevotum_sdk::core::Payload::Create(c) = &subject.intent().payload else {
        panic!("fixture")
    };
    let subject = *c.subject_id.as_bytes();
    let one = tx("transitions/spend-100");
    let two = tx("transitions/spend-950");
    let (root, codes) = app.finalize(2, vec![one.clone(), two.clone()]).unwrap();
    app.commit().unwrap();
    assert_eq!(codes[0], "OK");
    assert_eq!(codes[1], "REPLAYED_NONCE");
    for (n, expected, raw_tx) in [(0, "OK", one), (1, "REPLAYED_NONCE", two)] {
        let q = Query::Receipt(n);
        let proof = app.query(2, &q).unwrap();
        let data = n1::verify(3, &root, 2, &q, &proof).unwrap().unwrap();
        let r = n1::Receipt::decode(data).unwrap();
        assert_eq!(r.code, expected);
        assert_eq!(r.transaction, n1::hash(b"tx", &[&raw_tx]));
        if n == 1 {
            assert_eq!(r.before, r.after);
        } else {
            assert_ne!(r.before, r.after);
        }
        assert!(n1::verify(2, &root, 2, &q, &proof).is_err());
    }
    let balance = |q| {
        let proof = app.query(2, &q).unwrap();
        let raw = n1::verify(3, &root, 2, &q, &proof).unwrap().unwrap();
        n1::account::Account::decode(raw).unwrap().balance
    };
    assert_eq!(balance(Query::Before(0, subject)), 1000);
    assert_eq!(balance(Query::After(0, subject)), 899);
    assert_eq!(balance(Query::Before(1, subject)), 899);
    assert_eq!(balance(Query::After(1, subject)), 899);
    let q = Query::Account([0xff; 48]);
    let proof = app.query(2, &q).unwrap();
    assert!(n1::verify(3, &root, 2, &q, &proof).unwrap().is_none());
    assert!(n1::verify(3, &root, 2, &Query::Account(subject), &proof).is_err());
    let mut tampered = proof.clone();
    let i = tampered.len() - 1;
    tampered[i] ^= 1;
    assert!(n1::verify(3, &root, 2, &q, &tampered).is_err());
    let q = Query::Meta;
    let historical = app.query(1, &q).unwrap();
    assert!(n1::verify(3, &root, 2, &q, &historical).is_err());
}
