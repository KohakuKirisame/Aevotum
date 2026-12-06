# Aevotum Vault Desktop

Vault Desktop inspects a Vault signing request or replays an N0 evidence bundle on macOS ARM64 and Windows x86_64. The app runs offline using the Rust SDK and the platform WebView. Only the local main window receives the four file and review commands and the window appearance setting.

## Appearance and language

The workspace follows the system theme and language on first launch. The two selectors in the title area also let you choose light or dark and English, Simplified Chinese or Traditional Chinese. The workspace remembers only these display preferences. You can switch while inspecting a file or reading a result. The checkpoint, report bytes, fixed diagnostic codes and canonical English signing review keep their protocol representation. Native file dialogs use localized prompts and the operating system’s standard controls.

## Open a file

1. Choose **Evidence bundle** or **Signing request**, then **Browse** for a single `.evidence` or `.avreq` file.
2. Enter the trusted genesis and expected endpoint from an independent record, or choose **Load JSON**. The checkpoint file has exactly two string fields, `trusted_genesis` and `expected_endpoint`. The latter has the form `event_count:height:execution_digest`. Both digests use 96 lowercase hex characters.
3. Choose **Verify evidence** or **Inspect request**. Evidence results show the eight checks, the verified height or the rejection stage. Requests show the reconstructed intent, fee, authority and exchange fingerprint.
4. For an evidence result, choose **Export report** and a new `.json` filename. Accepted and rejected results both use the frozen VerificationReport v1 schema. Counts and heights are decimal strings. The native host writes the exact SDK report and refuses to replace an existing file.

To try the public recovery sample, run `python3 scripts/preview_reports.py --output .local/preview` from the repository root on macOS or Linux. Open `.local/preview/histories/recovery.evidence`. The independently recorded synthetic genesis and recovery endpoint are in the [public fixture catalog](../../crates/evidence/tests/fixtures/reports/cases.json). The accepted sample ends at height 31 with 18 events. A production checkpoint must come from a source you trust independently of the submitted file.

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
