//! Native WebView test host. Only this separate executable accepts a scripted picker.
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn main() {
    use aevotum_vault_desktop::native;
    use serde_json::Value;
    use std::{collections::VecDeque, fs, path::PathBuf, sync::Mutex};
    use tauri::{Manager, webview::PageLoadEvent};
    let root = PathBuf::from(std::env::args_os().nth(1).expect("fixture"));
    let capture = std::env::args().nth(2).as_deref() == Some("--capture");
    let plan: Vec<[String; 2]> =
        serde_json::from_slice(&fs::read(root.join("plan.json")).unwrap()).unwrap();
    let mut files = VecDeque::new();
    let mut actions = vec![];
    for [action, value] in plan {
        if matches!(action.as_str(), "open" | "save" | "cancel") {
            files.push_back((action, PathBuf::from(value)));
        } else if !(action == "click" && value == "Signing and recovery") {
            actions.push([action, value]);
        }
    }
    let script = format!(
        "({})({}, {})",
        include_str!("../../tests/custody-native.js"),
        serde_json::to_string(&actions).unwrap(),
        capture
    );
    let picker = Mutex::new(files);
    native::builder(move |dialog, _| {
        let (kind, path) = picker
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected dialog");
        let (actual, ext) = match dialog {
            native::Dialog::CustodyInput(slot) => ("open", slot.extension()),
            native::Dialog::CustodyOutput(ext, _) => ("save", ext),
            _ => panic!("review command in custody window"),
        };
        if kind == "cancel" {
            return None;
        }
        assert_eq!(kind, actual);
        assert_eq!(path.extension().unwrap(), ext);
        Some(path)
    })
    .setup(move |app| {
        let config = app
            .config()
            .app
            .windows
            .iter()
            .find(|c| c.label == "custody")
            .unwrap()
            .clone();
        native::window(app, &config)?
            .on_page_load(move |window, event| {
                if event.event() == PageLoadEvent::Finished {
                    window.eval(&script).unwrap();
                }
            })
            .on_document_title_changed(move |window, title| {
                if capture
                    && let Some(view) = title.strip_prefix("M3.capture-")
                    && matches!(
                        view,
                        "en-light" | "en-dark" | "zh-Hans-light" | "zh-Hans-dark"
                    )
                {
                    let path = root.join(format!("{view}.html"));
                    let ack = window.clone();
                    window
                        .eval_with_callback(include_str!("../../tests/snapshot.js"), move |raw| {
                            let html: String = serde_json::from_str(&raw).expect("captured HTML");
                            assert!(
                                html.len() < 1_000_000
                                    && !html.contains("public-synthetic-demo-passphrase")
                            );
                            fs::write(&path, html).unwrap();
                            ack.eval("window.custodyShotReady=true").unwrap();
                        })
                        .unwrap();
                }
                if title == "M3.result" {
                    let handle = window.app_handle().clone();
                    let out = root.join("webview.json");
                    window
                        .eval_with_callback("JSON.stringify(window.custodyResult)", move |json| {
                            let data: String = serde_json::from_str(&json).unwrap();
                            let value: Value = serde_json::from_str(&data).unwrap();
                            fs::write(&out, data).unwrap();
                            handle.exit(if value["passed"] == true { 0 } else { 1 });
                        })
                        .unwrap();
                }
            })
            .build()?;
        Ok(())
    })
    .run(tauri::generate_context!())
    .expect("native custody test host");
}
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn main() {
    eprintln!("Requires a supported native WebView");
    std::process::exit(2);
}
