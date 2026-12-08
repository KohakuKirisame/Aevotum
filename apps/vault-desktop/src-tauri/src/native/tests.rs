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

#[test]
fn replacing_or_cancelling_a_wallet_pin_removes_its_trust() {
    let dir = tempfile::tempdir().unwrap();
    let pin = dir.path().join("pin.json");
    let false_proof = dir.path().join("substitute.avproof");
    let chain = "42".repeat(32);
    let valid = serde_json::json!({"network":format!("aevotum-n1-{}",&chain[..32]),"chain_id":chain,
        "genesis":"33".repeat(48),"header_height":"2","app_hash":"99".repeat(32)});
    fs::write(&pin, valid.to_string()).unwrap();
    fs::write(&false_proof, br#"{"meta_proof":"00","account_proof":"00"}"#).unwrap();
    let app = app(vec![Some(pin), Some(false_proof), None]);
    tauri::async_runtime::block_on(async {
        let options = || FileOptions {
            language: Language::English,
        };
        let address = || Watch {
            subject: "11".repeat(48),
            language: Language::English,
        };
        assert!(matches!(
            wallet_verify(app.state(), address()).await,
            Err("WALLET_PIN_REQUIRED")
        ));
        assert_eq!(
            wallet_pin(app.state(), options())
                .await
                .unwrap()
                .header_height,
            "2"
        );
        assert!(matches!(
            wallet_verify(app.state(), address()).await,
            Err("WALLET_PROOF_REJECTED")
        ));
        assert!(matches!(
            wallet_pin(app.state(), options()).await,
            Err("CANCELLED")
        ));
        assert!(matches!(
            wallet_verify(app.state(), address()).await,
            Err("WALLET_PIN_REQUIRED")
        ));
        let transfer = Transfer {
            subject: "11".repeat(48),
            recipient: "22".repeat(48),
            amount: "1".into(),
            expires_at_height: "2".into(),
        };
        assert!(matches!(
            wallet_prepare(app.state(), transfer).await,
            Err("WALLET_ACCOUNT_REQUIRED")
        ));
    });
    let injection = serde_json::json!({"subject":"11".repeat(48),"path":"/tmp/substitute.avproof"});
    assert!(serde_json::from_value::<Watch>(injection).is_err());
}
