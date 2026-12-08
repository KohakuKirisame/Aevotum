//! Native WebView acceptance driver. Only this executable supplies scripted file choices.
#[cfg(target_os = "macos")]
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
    let mut args = std::env::args_os().skip(1);
    let first = args.next().expect("fixture directory");
    if first == "--prepare" {
        prepare_fixtures(&PathBuf::from(args.next().expect("fixture directory")));
        return;
    }
    let root = PathBuf::from(first);
    let restart = std::env::var("AEVOTUM_SMOKE_PHASE").as_deref() == Ok("book-restart");
    let capture = !restart && args.next().is_some_and(|s| s == "--capture");
    let fixture: Value =
        serde_json::from_slice(&fs::read(root.join("smoke.json")).unwrap()).unwrap();
    fs::write(
        root.join("webview-version.txt"),
        tauri::webview_version().unwrap(),
    )
    .unwrap();
    let mut choices: VecDeque<(String, Option<String>)> =
        serde_json::from_value(fixture["dialogs"].clone()).unwrap();
    let base = root.clone();
    let picker = Mutex::new(move |dialog| {
        let expected = match dialog {
            Dialog::Input(kind) => kind.extension(),
            Dialog::Checkpoint => "checkpoint",
            Dialog::Report => "report",
            Dialog::WalletPin => "wallet-pin",
            Dialog::WalletProof => "wallet-proof",
            Dialog::CustodyInput(_) | Dialog::CustodyOutput(_, _) => {
                panic!("unexpected custody dialog in review window")
            }
        };
        let (kind, path) = choices.pop_front().expect("unexpected native dialog");
        assert_eq!(kind, expected);
        path.map(|p| base.join(p))
    });
    let script = format!(
        "({})({}, false, {}, {}, {}, {})",
        include_str!("../../tests/native.js"),
        fixture["context"],
        fixture["matrix"],
        include_str!("../../tests/views.js"),
        capture,
        restart
    );
    let restricted = format!("({})({{}}, true)", include_str!("../../tests/native.js"));
    let builder = native::builder_with_address_book(
        move |dialog, _lang| picker.lock().unwrap()(dialog),
        root.join("wallet-profile"),
    );
    builder
        .setup(move |app| {
            // Isolate this pair of real windows in a shared test data store.
            let store_id = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
                .to_be_bytes();
            if !restart {
                let mut peer = app
                    .config()
                    .app
                    .windows
                    .iter()
                    .find(|window| window.label == "custody")
                    .unwrap()
                    .clone();
                peer.profile_identifier = Some(store_id);
                peer.focus = false;
                peer.width = 380.0;
                peer.height = 280.0;
                native::window(app, &peer)?.build()?;
            }
            let passed = Arc::new(Mutex::new(Vec::new()));
            for (label, script) in [("main", script), ("unprivileged", restricted)] {
                if restart && label != "main" {
                    continue;
                }
                let mut config = app.config().app.windows[0].clone();
                config.label = label.into();
                if label == "main" {
                    config.profile_identifier = Some(store_id);
                } else {
                    config.incognito = true;
                }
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
                            if window.label() == "main" && !restart {
                                window
                                    .eval("window.expectNativePreferencePeer=true")
                                    .unwrap();
                            }
                            window.eval(&script).expect("run WebView probe");
                        }
                    })
                    .on_document_title_changed(move |window, title| {
                        if label == "main"
                            && !restart
                            && let Some(number) = title.strip_prefix("G14.read-peer.")
                            && let Ok(number) = number.parse::<u32>()
                            && let Some(peer) = window.get_webview_window("custody")
                        {
                            let main = window.clone();
                            // Sample the real peer after each request. Reading does not apply
                            // the expected preferences or depend on an accessibility/title event.
                            peer.eval_with_callback(
                                r#"({
                                lang:document.documentElement.lang,dir:document.documentElement.dir,
                                theme:document.documentElement.dataset.theme,
                                choice:document.getElementById('language')?.value,
                                heading:document.querySelector('h1')?.textContent,
                                stored:localStorage.getItem('vault.language'),
                                storedTheme:localStorage.getItem('vault.theme')
                            })"#,
                                move |json| {
                                    let state: Value =
                                        serde_json::from_str(&json).unwrap_or(Value::Null);
                                    let response =
                                        serde_json::json!({"id": number, "state": state});
                                    let _ =
                                        main.eval(format!("window.nativePeerReading={response}"));
                                },
                            )
                            .expect("read native peer display");
                        }
                        if capture
                            && label == "main"
                            && let Some(name) = title.strip_prefix("capture:")
                            && matches!(
                                name.split('-').collect::<Vec<_>>().as_slice(),
                                [
                                    "evidence" | "history" | "request" | "wallet" | "transfer",
                                    "en" | "zh" | "hant" | "ar" | "de",
                                    "light" | "dark"
                                ]
                            )
                        {
                            let path = output.join(format!("{name}.html"));
                            let ack = window.clone();
                            window
                                .eval_with_callback(
                                    include_str!("../../tests/snapshot.js"),
                                    move |json| {
                                        let html: String =
                                            serde_json::from_str(&json).expect("rendered document");
                                        assert!(html.len() < 1_000_000);
                                        fs::write(&path, html).unwrap();
                                        ack.eval("window.captureSaved=true").unwrap();
                                    },
                                )
                                .unwrap();
                        }
                        if title == "G14.done" {
                            let path = if restart {
                                output.join("book-restart.json")
                            } else {
                                output.join(format!("{label}.json"))
                            };
                            let complete = Arc::clone(&done);
                            let handle = window.app_handle().clone();
                            window
                                .eval_with_callback("window.nativeG14Record", move |json| {
                                    let data: Value =
                                        serde_json::from_str(&json).expect("native view result");
                                    fs::write(&path, json).unwrap();
                                    if data["passed"] != true {
                                        eprintln!("{label}: {data}");
                                        handle.exit(1);
                                        return;
                                    }
                                    let mut seen = complete.lock().unwrap();
                                    if !seen.contains(&label) {
                                        seen.push(label);
                                    }
                                    if restart || seen.len() == 2 {
                                        handle.exit(0);
                                    }
                                })
                                .unwrap();
                        }
                    })
                    .build()?;
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("native smoke runtime");
}

fn prepare_fixtures(dir: &std::path::Path) {
    use aevotum_sdk::{core, evidence::VerificationContext};
    use aevotum_vault_desktop::workspace::Checkpoint;
    use std::fs;
    // Existing public journals supply well-formed receipts and a signed genesis.
    // These two diagnostic controls test the displayed event index and ledger reason.
    use aevotum_sdk::{evidence::HEADER_BYTES, policy::local_log};
    let histories = dir.join("preview/histories");
    let bundle = fs::read(histories.join("recovery.evidence")).unwrap();
    let mut journal = local_log::decode(&bundle[HEADER_BYTES..]).unwrap();
    let save = |name: &str, j: &local_log::Journal| {
        let log =
            local_log::encode(&j.genesis, &j.genesis_witnesses, &j.events, j.terminal).unwrap();
        let mut bytes = bundle[..HEADER_BYTES - 4].to_vec();
        bytes.extend_from_slice(&(log.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&log);
        fs::write(histories.join(name), bytes).unwrap();
    };
    let mut bad_genesis = journal.clone();
    *bad_genesis.genesis_witnesses.last_mut().unwrap() ^= 1;
    save("bad-genesis.evidence", &bad_genesis);
    let alternative = fs::read(histories.join("pre-freeze.evidence")).unwrap();
    journal.events[7] = local_log::decode(&alternative[HEADER_BYTES..])
        .unwrap()
        .events[7]
        .clone();
    save("mixed-receipt.evidence", &journal);
    let inputs = dir.join("preview/histories/producer/inputs/transitions");
    let checkpoint = Checkpoint::load(&dir.join("request-context.json")).unwrap();
    let context =
        VerificationContext::from_text(&checkpoint.trusted_genesis, &checkpoint.expected_endpoint)
            .unwrap();
    let mut witnesses =
        core::decode_witnesses(&fs::read(inputs.join("begin-witnesses.cbor")).unwrap()).unwrap();
    witnesses.authorization.clear();
    let target_proofs = core::encode_witnesses(&witnesses).unwrap();
    fs::write(dir.join("target-pops.cbor"), &target_proofs).unwrap();
    let request = aevotum_vault::request::export(
        &fs::read(inputs.join("begin.cbor")).unwrap(),
        &target_proofs,
        &fs::read(dir.join("before.evidence")).unwrap(),
        context,
    )
    .unwrap();
    fs::write(dir.join("recovery.avreq"), request).unwrap();
}

#[cfg(not(target_os = "macos"))]
fn main() {
    let mut args = std::env::args_os().skip(1);
    if let (Some(mode), Some(dir), None) = (args.next(), args.next(), args.next())
        && mode == "--prepare"
    {
        prepare_fixtures(std::path::Path::new(&dir));
        return;
    }
    eprintln!("Use --prepare DIR to generate synthetic UI fixture files.");
    std::process::exit(2);
}
