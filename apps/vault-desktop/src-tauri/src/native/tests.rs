use super::*;
use std::collections::VecDeque;
use std::fs;
use tauri::Manager;

fn invalid_context() -> Checkpoint {
    Checkpoint {
        trusted_genesis: "00".repeat(48),
        expected_endpoint: format!("0:0:{}", "00".repeat(48)),
    }
}

fn app(choices: Vec<Option<PathBuf>>) -> tauri::App<tauri::test::MockRuntime> {
    let queue = Mutex::new(VecDeque::from(choices));
    let app = tauri::test::mock_app();
    app.manage(Arc::new(Host::new(move |_, _| {
        queue
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected picker")
    })));
    app
}

fn input() -> Select {
    Select {
        kind: Kind::Evidence,
        language: Language::English,
    }
}

#[test]
fn cancelled_save_can_retry_and_replaced_report_cannot_write() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("broken.evidence");
    let output = dir.path().join("report.json");
    fs::write(&source, b"truncated").unwrap();
    let app = app(vec![
        Some(source.clone()),
        None,
        Some(output.clone()),
        Some(output.clone()),
        None,
    ]);
    tauri::async_runtime::block_on(async {
        let selection = select_input(app.state(), input()).await.unwrap();
        let review = review_input(
            app.state(),
            Inspect {
                id: selection.id.clone(),
                checkpoint: invalid_context(),
            },
        )
        .await
        .unwrap();
        let Review::Evidence {
            request_id,
            report,
            history,
        } = review
        else {
            panic!("expected evidence")
        };
        assert!(history.is_none());
        let diagnosis: serde_json::Value = serde_json::from_str(&report).unwrap();
        assert_eq!(diagnosis["error"]["code"], "MALFORMED");
        let save = || Export {
            request_id: request_id.clone(),
            language: Language::English,
        };
        assert_eq!(export_report(app.state(), save()).await, Err("CANCELLED"));
        assert!(!output.exists());
        export_report(app.state(), save()).await.unwrap();
        assert_eq!(fs::read_to_string(&output).unwrap(), format!("{report}\n"));
        assert_eq!(export_report(app.state(), save()).await, Err("FILE_EXISTS"));
        assert!(matches!(
            select_input(app.state(), input()).await,
            Err("CANCELLED")
        ));
        assert_eq!(export_report(app.state(), save()).await, Err("NO_REPORT"));
        assert!(matches!(
            review_input(
                app.state(),
                Inspect {
                    id: selection.id,
                    checkpoint: invalid_context()
                }
            )
            .await,
            Err("NO_SELECTION")
        ));
        assert_eq!(fs::read(source).unwrap(), b"truncated");
    });
}

#[test]
fn cancelled_checkpoint_expires_previous_export_and_keeps_file_for_another_review() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("public.evidence");
    fs::write(&source, [1, 2, 3]).unwrap();
    let app = app(vec![Some(source), None]);
    tauri::async_runtime::block_on(async {
        let file = select_input(app.state(), input()).await.unwrap();
        let inspect = || Inspect {
            id: file.id.clone(),
            checkpoint: invalid_context(),
        };
        let Review::Evidence {
            request_id: first, ..
        } = review_input(app.state(), inspect()).await.unwrap()
        else {
            panic!()
        };
        assert!(matches!(
            select_checkpoint(
                app.state(),
                FileOptions {
                    language: Language::English
                }
            )
            .await,
            Err("CANCELLED")
        ));
        let stale = || Export {
            request_id: first.clone(),
            language: Language::English,
        };
        assert_eq!(export_report(app.state(), stale()).await, Err("NO_REPORT"));
        let Review::Evidence {
            request_id: next, ..
        } = review_input(app.state(), inspect()).await.unwrap()
        else {
            panic!()
        };
        assert_ne!(next, first);
        assert_eq!(
            export_report(app.state(), stale()).await,
            Err("STALE_REQUEST")
        );
    });
}

#[test]
fn competing_dialog_is_busy_and_a_failed_choice_releases_the_permit() {
    let app = app(vec![None]);
    tauri::async_runtime::block_on(async {
        let host = app.state::<Arc<Host>>();
        let permit = Permit::take(&host.dialog).unwrap();
        assert!(matches!(
            select_input(app.state(), input()).await,
            Err("BUSY")
        ));
        drop(permit);
        assert!(matches!(
            select_input(app.state(), input()).await,
            Err("CANCELLED")
        ));
        assert!(!host.dialog.load(Ordering::Acquire));
    });
}
