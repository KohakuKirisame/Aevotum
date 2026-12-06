//! Native WebView acceptance driver. Only this executable supplies scripted file choices.
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn main() {
    use aevotum_vault_desktop::native::{self, Dialog};
    use serde_json::Value;
    use std::{
        collections::VecDeque,
        fs,
        path::PathBuf,
        sync::{Arc, Mutex},
    };
    use tauri::{Manager, webview::PageLoadEvent};
    let root = PathBuf::from(std::env::args_os().nth(1).expect("fixture directory"));
    let fixture: Value =
        serde_json::from_slice(&fs::read(root.join("smoke.json")).unwrap()).unwrap();
    fs::write(
        root.join("webview-version.txt"),
        tauri::webview_version().unwrap(),
    )
    .unwrap();
    prepare_recovery_request(&root);
    let mut choices: VecDeque<(String, Option<String>)> =
        serde_json::from_value(fixture["dialogs"].clone()).unwrap();
    let base = root.clone();
    let picker = Mutex::new(move |dialog| {
        let expected = match dialog {
            Dialog::Input(kind) => kind.extension(),
            Dialog::Checkpoint => "checkpoint",
            Dialog::Report => "report",
        };
        let (kind, path) = choices.pop_front().expect("unexpected native dialog");
        assert_eq!(kind, expected);
        path.map(|p| base.join(p))
    });
    let script = format!(
        "({})({}, false)",
        include_str!("../../tests/native.js"),
        fixture["context"]
    );
    let restricted = format!("({})({{}}, true)", include_str!("../../tests/native.js"));
    native::builder(move |dialog, _lang| picker.lock().unwrap()(dialog))
        .setup(move |app| {
            let passed = Arc::new(Mutex::new(Vec::new()));
            for (label, script) in [("main", script), ("unprivileged", restricted)] {
                let mut config = app.config().app.windows[0].clone();
                config.label = label.into();
                config.incognito = true;
                // Hidden WKWebViews throttle timers. Keep the main UI and the small ACL probe visible.
                if label != "main" {
                    config.width = 220.0;
                    config.height = 120.0;
                    config.focus = false;
                }
                let done = Arc::clone(&passed);
                let output = root.clone();
                native::window(app, &config)?
                    .on_page_load(move |window, event| {
                        if event.event() == PageLoadEvent::Finished {
                            window.eval(&script).expect("run WebView probe");
                        }
                    })
                    .on_document_title_changed(move |window, title| {
                        if let Some(record) = title.strip_prefix("G13:") {
                            let data: Value = serde_json::from_str(record).expect("test result");
                            fs::write(output.join(format!("{label}.json")), record).unwrap();
                            if data["passed"] != true {
                                eprintln!("{label}: {data}");
                                window.app_handle().exit(1);
                            } else {
                                let mut seen = done.lock().unwrap();
                                if !seen.contains(&label) {
                                    seen.push(label);
                                }
                                if seen.len() == 2 {
                                    window.app_handle().exit(0);
                                }
                            }
                        }
                    })
                    .build()?;
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("native smoke runtime");
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn prepare_recovery_request(dir: &std::path::Path) {
    use aevotum_sdk::{core, evidence::VerificationContext};
    use aevotum_vault_desktop::workspace::Checkpoint;
    use std::fs;
    let inputs = dir.join("preview/histories/producer/inputs/transitions");
    let checkpoint = Checkpoint::load(&dir.join("request-context.json")).unwrap();
    let context =
        VerificationContext::from_text(&checkpoint.trusted_genesis, &checkpoint.expected_endpoint)
            .unwrap();
    let mut witnesses =
        core::decode_witnesses(&fs::read(inputs.join("begin-witnesses.cbor")).unwrap()).unwrap();
    witnesses.authorization.clear();
    let request = aevotum_vault::request::export(
        &fs::read(inputs.join("begin.cbor")).unwrap(),
        &core::encode_witnesses(&witnesses).unwrap(),
        &fs::read(dir.join("before.evidence")).unwrap(),
        context,
    )
    .unwrap();
    fs::write(dir.join("recovery.avreq"), request).unwrap();
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn main() {
    eprintln!("Native smoke requires a supported WebView.");
    std::process::exit(2);
}
