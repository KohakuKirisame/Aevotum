use aevotum_vault_desktop::workspace::{Checkpoint, Kind, Workspace};
use std::fs;

#[test]
fn replacing_a_selection_during_replay_cannot_publish_or_export_old_results() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.evidence");
    fs::write(&path, b"incomplete evidence").unwrap();
    let mut ws = Workspace::default();
    let id = ws.begin_selection().unwrap();
    let bytes = Workspace::read_selection(Kind::Evidence, &path).unwrap();
    let file = ws.select(id, Kind::Evidence, &path, bytes).unwrap();
    let job = ws.begin_review(&file.id).unwrap();
    let next = ws.begin_selection().unwrap();
    let review = job
        .run(&Checkpoint {
            trusted_genesis: String::new(),
            expected_endpoint: String::new(),
        })
        .unwrap();
    assert!(matches!(ws.finish(&job, review), Err("STALE_REQUEST")));
    assert!(matches!(
        ws.save(&next.to_string(), &dir.path().join("new.json")),
        Err("NO_REPORT")
    ));
    assert!(!dir.path().join("new.json").exists());
}

#[test]
fn checkpoint_schema_and_file_admission() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("record.json");
    for data in [
        r#"{"trusted_genesis":"x","expected_endpoint":"y"}"#,
        r#"{"trusted_genesis":"","trusted_genesis":"","expected_endpoint":""}"#,
    ] {
        fs::write(&p, data).unwrap();
        assert!(matches!(Checkpoint::load(&p), Err("INVALID_CHECKPOINT")));
    }
    fs::write(&p, vec![b'x'; 4097]).unwrap();
    assert!(matches!(Checkpoint::load(&p), Err("RESOURCE_LIMIT")));
    assert!(matches!(
        Workspace::read_selection(Kind::Evidence, &p),
        Err("FILE_SCOPE")
    ));
    let directory = dir.path().join("folder.evidence");
    fs::create_dir(&directory).unwrap();
    assert!(Workspace::read_selection(Kind::Evidence, &directory).is_err());
    #[cfg(unix)]
    {
        let link = dir.path().join("link.evidence");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(Workspace::read_selection(Kind::Evidence, &link).is_err());
    }
    #[cfg(windows)]
    {
        assert!(matches!(
            Workspace::read_selection(
                Kind::Evidence,
                &dir.path().join("record.json:stream.evidence")
            ),
            Err("FILE_SCOPE")
        ));
    }
}
