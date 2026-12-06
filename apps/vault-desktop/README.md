# Aevotum Vault Desktop

Vault Desktop inspects a Vault signing request or replays an N0 evidence bundle on macOS ARM64 and Windows x86_64. The app runs offline using the Rust SDK and the platform WebView. Only the local main window receives the four file and review commands and the window appearance setting.

## Download 0.2.0

Extract the ZIP for your CPU. On Apple silicon, open **Aevotum Vault.app**. On x64 Windows, open **Aevotum Vault.exe** with the Microsoft Edge WebView2 runtime installed. The release includes the SHA-256 digest of each archive. The macOS application has an ad-hoc signature and the Windows executable is unsigned. [macOS ARM64](https://github.com/KohakuKirisame/Aevotum/releases/download/vault-desktop-v0.2.0/Vault-Desktop-aarch64-apple-darwin.zip) · [Windows x86_64](https://github.com/KohakuKirisame/Aevotum/releases/download/vault-desktop-v0.2.0/Vault-Desktop-x86_64-pc-windows-msvc.zip) · [SHA256SUMS.txt](https://github.com/KohakuKirisame/Aevotum/releases/download/vault-desktop-v0.2.0/SHA256SUMS.txt)

## Appearance and language

The workspace follows the system theme and language on first launch. The two selectors in the title area also let you choose light or dark and English, Simplified Chinese or Traditional Chinese. The workspace remembers only these display preferences. You can switch while inspecting a file or reading a result. The checkpoint, report bytes, fixed diagnostic codes and canonical English signing review keep their protocol representation. Native file dialogs use localized prompts and the operating system’s standard controls.

## Open a file

1. Choose **Evidence verification** or **Request review**, then **Browse** for a single `.evidence` or `.avreq` file.
2. Enter the trusted genesis and expected endpoint from an independent record, or choose **Load JSON**. The checkpoint file has exactly two string fields, `trusted_genesis` and `expected_endpoint`. The latter has the form `event_count:height:execution_digest`. Both digests use 96 lowercase hex characters.
3. Choose **Verify evidence** or **Inspect request**. Evidence results show the eight checks, the verified height or the rejection stage. Requests show the reconstructed intent, fee, authority and exchange fingerprint.
4. For an evidence result, choose **Export report** and a new `.json` filename. Accepted and rejected results both use the frozen VerificationReport v1 schema. Counts and heights are decimal strings. The native host writes the exact SDK report and refuses to replace an existing file.

To try the public recovery sample, run `python3 scripts/preview_reports.py --output .local/preview` from the repository root on macOS or Linux. Open `.local/preview/histories/recovery.evidence`. The independently recorded synthetic genesis and recovery endpoint are in the [public fixture catalog](../../crates/evidence/tests/fixtures/reports/cases.json). The accepted sample ends at height 31 with 18 events. A production checkpoint must come from a source you trust independently of the submitted file.

## Read the three views

| View | What you can check |
| --- | --- |
| Request review | Inspect the recipient and amount or the proposed recovery target, the current epoch, sequence, fees, validity window and required algorithms per member. Expand the target policies, chain context and canonical English review for full fingerprints. This is a proposal for a separate signer. |
| Evidence verification | Read the eight verification checks, input digest, trusted genesis, expected endpoint, verified height, scope and freshness. A rejection includes its native stage and reason, with the event index and ledger cause when available. Exporting saves the frozen VerificationReport v1. |
| History timeline | Switch from evidence without reopening the file. Filter operations, rejected attempts or all events, including height advances. Expand a row for its subject, receipt and intent digests. Epochs and authority status come from replayed account state on each side of the event. A rejected bundle supplies no timeline. |

The N0 evidence profile is `local-replay-v1`. Its signature scope covers genesis and accepted operations. A standalone `aevotum crypto verify` success has scope `signature_primitive_only`. The two have separate entry points.

To compare an evidence file outside the GUI, run `aevotum evidence report FILE GENESIS ENDPOINT` for the diagnostic report or `aevotum evidence history FILE GENESIS ENDPOINT` for the report and timeline. The public Rust SDK exposes `evidence::inspect(ReportInput::Bytes(bytes), genesis, endpoint)`. The history entry points compute the timeline in the same verification pass and check the caller’s endpoint before returning any events.

## Build and run

Use Node.js 24.17.0 with npm, Python 3.11+, and the Rust toolchain pinned at the repository root. macOS requires Xcode Command Line Tools. Windows requires the x64 MSVC C++ build tools, Windows SDK, rustup and the Microsoft Edge WebView2 runtime.

From the repository root, an end-to-end check builds the native application, runs the test suite and opens the bundled React interface in WKWebView or WebView2. It creates a new output directory.

```sh
python3 scripts/check_desktop.py --output .local/desktop-check
```

On Windows use `python` in place of `python3`. On macOS the script can use the installation from `scripts/bootstrap.py`. Otherwise it uses the host's rustup installation. Open the `.app` or `.exe` in the resulting platform ZIP. Native CI also attaches the two development builds and their verification records to each successful workflow. Developer ID notarization and Authenticode signing belong to release packaging. [Native builds](https://github.com/KohakuKirisame/Aevotum/actions/workflows/desktop.yml)

To rebuild only the application with the pinned Rust compiler available on PATH, run the following in `apps/vault-desktop`. The Windows executable can also be built with `--no-bundle`.

```sh
npm ci
npm run tauri -- build --no-bundle -- --locked
```

## Read-only boundary

The native picker selects one regular file. Rust checks its type and size before review, takes an immutable snapshot, and passes only a handle and basename to the interface. An evidence bundle allows 64 MiB plus its fixed envelope and at most 1,024 events. A Vault request adds the bounded operation, review text and framing. Checkpoints allow 4 KiB. One verification worker runs at a time. Replacing an input invalidates its outstanding review and export handle.

The four file and review commands are `select_input`, `select_checkpoint`, `review_input` and `export_report`. The additional presentation command, `set_appearance`, accepts only system, light or dark and targets the invoking window. The local capability specifies each command by name. The CSP confines scripts, styles, fonts and images to bundled assets and connections to the native IPC transport. Generic filesystem, shell, signing, key import and ledger submission have no renderer interface. The offline signing and key-backup workflow is available in the [Vault CLI](../../crates/vault/README.md).

The native acceptance driver runs the production UI, IPC handlers, file admission, export and window permissions. A separate test executable supplies deterministic responses in place of the interactive OS picker. The desktop binary always uses the native dialog. Tests compare accepted and rejected report bytes with the CLI and check that all original inputs retain their SHA-256 digests. [VerificationReport v1 schema](../../crates/evidence/schema/verification-report-v1.json)

The verification-only SDK opens the same payment, recovery and altered `.avreq` files and receives the same external checkpoint as the desktop and CLI. Valid requests produce identical canonical reviews and exchange IDs. All three reject the altered exchange with `REQUEST_MISMATCH`.
