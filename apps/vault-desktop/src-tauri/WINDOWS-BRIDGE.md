# Vault Windows Bridge v1

The Windows shell starts `resources/native/aevotum-vault-windows-service.exe`
with no arguments and private redirected stdin and stdout. It hides the child's
console and assigns the command scope from the authenticated window. Only the
trusted shell owns the pipes. Each request runs to completion before the next
request starts. Closing stdin shuts down the child once the current command
finishes.

## Framing

A request contains a four-byte unsigned big-endian JSON byte length, one scope
byte, and that many bytes of UTF-8 JSON. The JSON body may contain up to 65,536
bytes. Scope 0 belongs to the main window. Scope 1 belongs to the custody
window.

```json
{"v":1,"id":1,"command":"wallet_book_list","input":{}}
```

A response contains a four-byte unsigned big-endian JSON byte length followed
by that many bytes of UTF-8 JSON, up to 16 MiB. The response echoes the request
id. An unreadable envelope uses id 0. A truncated frame or invalid frame length
closes the pipe.

```json
{"v":1,"id":1,"ok":true,"value":[]}
{"v":1,"id":2,"ok":false,"error":"WINDOW_SCOPE"}
```

## Commands

| Scope | Command | Input fields |
| --- | --- | --- |
| Main | `select_input` | `kind`, optional `language` |
| Main | `select_checkpoint` | optional `language` |
| Main | `review_input` | `id`, `checkpoint` |
| Main | `export_report` | `request_id`, optional `language` |
| Main | `wallet_pin` | optional `language` |
| Main | `wallet_verify` | `subject`, optional `language` |
| Main | `wallet_prepare` | `subject`, `recipient`, `amount`, `expires_at_height` |
| Main | `wallet_book_list` | empty object |
| Main | `wallet_book_save` | `entry`, optional `expected_alias` |
| Main | `wallet_book_remove` | `entry` |
| Main | `open_custody` | empty object |
| Custody | `custody_select` | `slot`, optional `language` |
| Custody | `custody_review` | `action`, optional `password`, `height`, `subject`, `language` |
| Custody | `custody_execute` | `ticket`, `answer`, `passwords`, optional `language` |
| Custody | `custody_checkpoint` | optional `language` |
| Custody | `custody_clear` | empty object |
| Both | `set_appearance` | `theme` |

The trusted shell handles window creation and appearance after the matching
command succeeds. It clears the custody session when the custody window closes.
The Rust host uses typed system dialogs for file selection and derives the
result formats from the action under approval. N1 execution takes an empty
`passwords` array and shows its independent system unlock window. Its password
stays out of the parent protocol.

The Windows host uses the same local address book directory as previous Vault
versions, under `%LOCALAPPDATA%/org.aevotum.vault.desktop`. On macOS, the same
binary target is available for shell development and selects the address book
under `$HOME/Library/Application Support/org.aevotum.vault.desktop`. The shipped
macOS desktop continues to use its Tauri window.

## Synthetic regression process

The separate `windows_service_probe` example drives the same framed Rust
commands with synthetic fixture paths. Build it with
`--features windows-service-probe --example windows_service_probe`.
The example reads `AEVOTUM_DESKTOP_MATRIX_DIR` and
`AEVOTUM_DESKTOP_MATRIX_MODE`. In `main` mode it consumes the scripted
`smoke.json` dialogs. In `reopen` mode it reuses the fixture's public wallet
profile and consumes a checkpoint and account proof. In `custody` mode it
consumes the open, save and cancel steps from `plan.json`.
