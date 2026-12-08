use super::*;
use serde_json::{Value, json};
use std::collections::VecDeque;

#[derive(Default)]
struct Fixture {
    choices: VecDeque<(&'static str, Option<PathBuf>)>,
}

impl Native for Fixture {
    fn choose(&mut self, dialog: Dialog, _: Language) -> Result<PathBuf> {
        let kind = match dialog {
            Dialog::Input(kind) => kind.extension(),
            Dialog::Checkpoint => "checkpoint",
            Dialog::WalletPin => "wallet-pin",
            Dialog::WalletProof => "wallet-proof",
            Dialog::Report => "report",
            Dialog::CustodyInput(slot) => slot.extension(),
            Dialog::CustodyOutput(extension, name) => {
                assert!(name.ends_with(extension));
                extension
            }
        };
        let (expected, path) = self.choices.pop_front().expect("unexpected chooser");
        assert_eq!(expected, kind);
        path.ok_or("CANCELLED")
    }

    fn unlock(&mut self, _: usize, _: &str, _: Language) -> Result<Vec<Zeroizing<String>>> {
        panic!("unexpected native unlock");
    }
}

fn request(scope: u8, id: u32, op: &str, input: Value) -> Vec<u8> {
    let payload = json!({"v": 1, "id": id, "command": op, "input": input});
    let body = serde_json::to_vec(&payload).unwrap();
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.push(scope);
    frame.extend(body);
    frame
}

fn read_output(bytes: &[u8]) -> Vec<Value> {
    let mut source = bytes;
    let mut results = Vec::new();
    while !source.is_empty() {
        let (length, rest) = source.split_at(4);
        let length = u32::from_be_bytes(length.try_into().unwrap()) as usize;
        let (value, rest) = rest.split_at(length);
        results.push(serde_json::from_slice(value).unwrap());
        source = rest;
    }
    results
}

fn invoke(host: &mut Host<Fixture>, scope: u8, command: &str, input: Value) -> Value {
    let mut output = Vec::new();
    serve(
        request(scope, 42, command, input).as_slice(),
        &mut output,
        host,
    )
    .unwrap();
    let values = read_output(&output);
    assert_eq!(values.len(), 1);
    assert_eq!(values[0]["id"], 42);
    values.into_iter().next().unwrap()
}

#[test]
fn rejects_cross_window_commands_frames_and_path_injection() {
    let temp = tempfile::tempdir().unwrap();
    let mut host = Host::new(Fixture::default(), Some(temp.path().join("vault")));
    let requests = [
        request(0, 1, "custody_select", json!({"slot":"key"})),
        request(1, 2, "wallet_book_list", json!({})),
        request(2, 3, "wallet_book_list", json!({})),
        request(
            0,
            4,
            "select_input",
            json!({"kind":"evidence","path":"arbitrary.evidence"}),
        ),
        request(0, 5, "wallet_book_list", json!({})),
        request(
            1,
            6,
            "custody_review",
            json!({"action":"n1_payment","password":"ignored"}),
        ),
        request(
            1,
            7,
            "custody_execute",
            json!({"ticket":"bad","answer":"SIGN","passwords":[]}),
        ),
        request(1, 8, "custody_clear", json!({})),
    ]
    .concat();
    let mut output = Vec::new();
    serve(requests.as_slice(), &mut output, &mut host).unwrap();
    let results = read_output(&output);
    assert_eq!(results.len(), 8);
    assert_eq!(
        results[0],
        json!({"v":1,"id":1,"ok":false,"error":"WINDOW_SCOPE"})
    );
    assert_eq!(results[1]["error"], "WINDOW_SCOPE");
    assert_eq!(results[2]["error"], "WINDOW_SCOPE");
    assert_eq!(results[3]["error"], "INVALID_REQUEST");
    assert_eq!(results[4], json!({"v":1,"id":5,"ok":true,"value":[]}));
    assert_eq!(results[5]["error"], "WALLET_INVALID_INPUT");
    assert_eq!(results[6]["error"], "REVIEW_REQUIRED");
    assert_eq!(results[7], json!({"v":1,"id":8,"ok":true,"value":null}));
    let oversized = [
        (MAX_REQUEST_BYTES as u32 + 1).to_be_bytes().as_slice(),
        &[0u8],
    ]
    .concat();
    output.clear();
    let error = serve(oversized.as_slice(), &mut output, &mut host).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(output.is_empty());
    assert_eq!(
        serve([0, 0].as_slice(), &mut output, &mut host)
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn address_book_persists_across_pipe_sessions_and_checks_old_alias() {
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("vault");
    let mut host = Host::new(Fixture::default(), Some(directory.clone()));
    let mut entry = json!({
        "network": format!("aevotum-n1-{}", "11".repeat(16)),
        "chain_id": "11".repeat(32),
        "genesis": "22".repeat(48),
        "subject": "33".repeat(48),
        "alias": "Treasury"
    });
    let inserted = invoke(&mut host, 0, "wallet_book_save", json!({"entry":entry}));
    assert_eq!(inserted["value"], json!([entry]));
    entry["alias"] = json!("Reserve");
    let stale = invoke(
        &mut host,
        0,
        "wallet_book_save",
        json!({
            "entry":entry, "expected_alias":"stale"
        }),
    );
    assert_eq!(stale["error"], "ADDRESS_BOOK_CONFLICT");
    let updated = invoke(
        &mut host,
        0,
        "wallet_book_save",
        json!({
            "entry":entry, "expected_alias":"Treasury"
        }),
    );
    assert_eq!(updated["value"], json!([entry]));
    let mut reopened = Host::new(Fixture::default(), Some(directory));
    let persisted = invoke(&mut reopened, 0, "wallet_book_list", json!({}));
    assert_eq!(persisted["value"], json!([entry]));
    let removed = invoke(
        &mut reopened,
        0,
        "wallet_book_remove",
        json!({"entry":entry}),
    );
    assert_eq!(removed["value"], json!([]));
}

#[test]
fn choosing_and_cancelling_a_typed_file_preserves_workspace_revision_rules() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("selection.avreq");
    std::fs::write(&source, b"immutable selected request bytes").unwrap();
    let choices = [
        ("avreq", Some(source)),
        ("avreq", None),
        ("wallet-pin", Some(temp.path().join("wrong-extension.txt"))),
    ]
    .into();
    let mut host = Host::new(Fixture { choices }, None);
    let response = invoke(&mut host, 0, "select_input", json!({"kind":"request"}));
    assert_eq!(response["value"]["name"], "selection.avreq");
    assert_eq!(response["value"]["kind"], "request");
    let id = response["value"]["id"].as_str().unwrap();
    let cancelled = invoke(&mut host, 0, "select_input", json!({"kind":"request"}));
    assert_eq!(cancelled["error"], "CANCELLED");
    let review = invoke(
        &mut host,
        0,
        "review_input",
        json!({
            "id":id, "checkpoint":{"trusted_genesis":"","expected_endpoint":""}
        }),
    );
    assert_eq!(review["error"], "NO_SELECTION");
    let bad_pin = invoke(&mut host, 0, "wallet_pin", json!({}));
    assert_eq!(bad_pin["error"], "FILE_SCOPE");
    assert!(host.native.choices.is_empty());
}

#[test]
fn rejects_duplicate_headers_wrong_versions_and_oversize_responses() {
    let mut host = Host::new(Fixture::default(), None);
    let duplicate = br#"{"v":1,"id":2,"id":2,"command":"custody_clear","input":{}}"#;
    let reply: Value = serde_json::from_slice(&host.reply(1, duplicate).unwrap()).unwrap();
    assert_eq!(
        reply,
        json!({"v":1,"id":0,"ok":false,"error":"INVALID_REQUEST"})
    );
    let version = br#"{"v":2,"id":5,"command":"custody_clear","input":{}}"#;
    let reply: Value = serde_json::from_slice(&host.reply(1, version).unwrap()).unwrap();
    assert_eq!(
        reply,
        json!({"v":1,"id":5,"ok":false,"error":"BRIDGE_VERSION"})
    );
    let unknown = invoke(&mut host, 0, "unlisted", json!({}));
    assert_eq!(unknown["error"], "UNKNOWN_COMMAND");
    assert_eq!(
        success(7, "x".repeat(MAX_RESPONSE_BYTES)),
        Err("RESOURCE_LIMIT")
    );
}
