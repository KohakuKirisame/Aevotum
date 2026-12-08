use aevotum_vault_desktop::{
    address_book::{AddressBook, Entry},
    wallet::Wallet,
};
use serde_json::json;
use std::{fs, path::PathBuf, process::Command};

fn entry(network: u8, account: u8, alias: &str) -> Entry {
    let chain_id = format!("{network:02x}").repeat(32);
    Entry {
        network: format!("aevotum-n1-{}", &chain_id[..32]),
        chain_id,
        genesis: "07".repeat(48),
        subject: format!("{account:02x}").repeat(48),
        alias: alias.into(),
    }
}

#[test]
fn persistence_across_processes_keeps_only_public_labels_and_never_grants_authority() {
    const PROFILE: &str = "AEVOTUM_TEST_ADDRESS_BOOK_REOPEN";
    let first = entry(3, 8, "测试地址");
    let other = entry(9, 8, "Other devnet");
    let renamed = entry(3, 8, "Updated");
    if let Some(path) = std::env::var_os(PROFILE) {
        let dir = PathBuf::from(path);
        let book = AddressBook::new(dir.clone()).unwrap();
        assert_eq!(book.list().unwrap(), [first.clone(), other.clone()]);
        let mut wallet = Wallet::default();
        assert_eq!(wallet.forget(&first.subject), Err("WALLET_PIN_REQUIRED"));
        assert!(matches!(
            wallet.prepare(&first.subject, &other.subject, "1", "2"),
            Err("WALLET_ACCOUNT_REQUIRED")
        ));
        assert_eq!(
            book.save(renamed.clone(), Some(&first.alias)).unwrap(),
            [renamed.clone(), other.clone()]
        );
        assert_eq!(book.remove(&first), Err("ADDRESS_BOOK_CONFLICT"));
        assert_eq!(book.remove(&other).unwrap(), [renamed]);
        eprintln!(
            "Fresh process reopened two network-scoped entries, required a fresh checkpoint, renamed one entry and deleted the other."
        );
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("vault-profile");
    let book = AddressBook::new(dir.clone()).unwrap();
    assert!(book.list().unwrap().is_empty());
    assert!(book.remove(&first).unwrap().is_empty());
    assert!(!dir.exists());
    assert_eq!(
        book.save(first.clone(), None).unwrap(),
        std::slice::from_ref(&first)
    );
    assert_eq!(
        book.save(first.clone(), None).unwrap(),
        std::slice::from_ref(&first)
    );
    assert_eq!(
        book.save(renamed.clone(), None),
        Err("ADDRESS_BOOK_CONFLICT")
    );
    book.save(other, None).unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "persistence_across_processes_keeps_only_public_labels_and_never_grants_authority",
            "--nocapture",
        ])
        .env(PROFILE, &dir)
        .status()
        .unwrap();
    assert!(child.success());
    assert_eq!(book.list().unwrap(), std::slice::from_ref(&renamed));
    let bytes = fs::read(dir.join("watch-addresses.json")).unwrap();
    let data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(data, json!({"version":1,"entries":[renamed]}));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.join("watch-addresses.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }
    assert!(book.remove(&renamed).unwrap().is_empty());
    assert!(AddressBook::new(dir).unwrap().list().unwrap().is_empty());
}
#[test]
fn unsupported_corrupt_oversized_and_duplicate_books_survive_failed_updates_byte_for_byte() {
    let tmp = tempfile::tempdir().unwrap();
    let book = AddressBook::new(tmp.path().into()).unwrap();
    let file = tmp.path().join("watch-addresses.json");
    let a = entry(3, 1, "Home");
    for (bytes, expected) in [
        (
            br#"{"version":2,"future_field":{"x":1}}"#.to_vec(),
            "ADDRESS_BOOK_VERSION",
        ),
        (
            br#"{"version":1,"entries":[],"app_hash":"bad"}"#.to_vec(),
            "ADDRESS_BOOK_INVALID",
        ),
        (
            br#"{"version":1,"entries":[],"entries":[]}"#.to_vec(),
            "ADDRESS_BOOK_INVALID",
        ),
        (b"{invalid".to_vec(), "ADDRESS_BOOK_INVALID"),
        (vec![b'x'; 96 * 1024 + 1], "ADDRESS_BOOK_LIMIT"),
        (
            serde_json::to_vec(&json!({"version":1,"entries":[a,a]})).unwrap(),
            "ADDRESS_BOOK_INVALID",
        ),
    ] {
        fs::write(&file, &bytes).unwrap();
        assert_eq!(book.list(), Err(expected));
        assert_eq!(book.save(a.clone(), None), Err(expected));
        assert_eq!(book.remove(&a), Err(expected));
        assert_eq!(fs::read(&file).unwrap(), bytes);
    }
}
#[test]
fn address_validation_and_capacity_do_not_overwrite_existing_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("wallet");
    let book = AddressBook::new(dir.clone()).unwrap();
    let mut invalid = entry(1, 2, "");
    invalid.genesis = "ab".repeat(300);
    assert_eq!(book.save(invalid, None), Err("ADDRESS_BOOK_INVALID"));
    let mut wrong_network = entry(1, 2, "");
    wrong_network.network = entry(3, 2, "").network;
    assert_eq!(book.save(wrong_network, None), Err("ADDRESS_BOOK_INVALID"));
    for label in ["a\nb", "unsafe\u{202e}name", " x ", "x".repeat(33).as_str()] {
        assert_eq!(
            book.save(entry(1, 2, label), None),
            Err("ADDRESS_BOOK_INVALID")
        );
    }
    assert!(!dir.exists());
    fs::create_dir(&dir).unwrap();
    let entries: Vec<_> = (0..128).map(|id| entry(1, id, "")).collect();
    let bytes = serde_json::to_vec(&json!({"version":1,"entries":entries})).unwrap();
    fs::write(dir.join("watch-addresses.json"), &bytes).unwrap();
    assert_eq!(
        book.save(entry(1, 128, ""), None),
        Err("ADDRESS_BOOK_LIMIT")
    );
    assert_eq!(fs::read(dir.join("watch-addresses.json")).unwrap(), bytes);
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join("watch-addresses.lock"))
        .unwrap();
    lock.lock().unwrap();
    assert_eq!(book.remove(&entries[0]), Err("ADDRESS_BOOK_BUSY"));
    drop(lock);
    assert_eq!(book.remove(&entries[0]).unwrap().len(), 127);
}
#[cfg(unix)]
#[test]
fn redirected_directory_data_and_lock_are_rejected() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("profile");
    let external = tmp.path().join("external");
    fs::create_dir(&external).unwrap();
    let book = AddressBook::new(dir.clone()).unwrap();
    let record = entry(3, 4, "");
    symlink(&external, &dir).unwrap();
    assert_eq!(book.save(record.clone(), None), Err("ADDRESS_BOOK_IO"));
    assert_eq!(fs::read_dir(&external).unwrap().count(), 0);
    fs::remove_file(&dir).unwrap();
    fs::create_dir(&dir).unwrap();
    let target = external.join("target.json");
    fs::write(&target, b"keep").unwrap();
    for filename in ["watch-addresses.lock", "watch-addresses.json"] {
        symlink(&target, dir.join(filename)).unwrap();
        assert_eq!(book.save(record.clone(), None), Err("ADDRESS_BOOK_IO"));
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        fs::remove_file(dir.join(filename)).unwrap();
    }
}
