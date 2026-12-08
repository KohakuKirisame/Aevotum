# Aevotum Vault Desktop

Vault Desktop 0.5.0 is a personal wallet for the Aevotum N1 development network. **Wallet** opens public account proofs and prepares native test-asset transfers. **Verification** checks N0 evidence, signing requests and account history. **Signing and recovery** opens the isolated local window for encrypted keys and explicit authorization. The desktop works offline on macOS ARM64 and Windows x86_64.

## Install

Choose the Vault Desktop release for your platform and compare the installer with the SHA-256 digest published alongside it. On macOS use `shasum -a 256 FILE.dmg`, then mount the image, copy **Aevotum Vault.app** to Applications and eject it. On Windows use `Get-FileHash FILE.exe -Algorithm SHA256` in PowerShell, then run the current-user NSIS installer. The Windows installer includes Chromium 156 via Electron 45.6.1 and runs offline. Windows installation and signing are assigned to manual acceptance. [Acceptance steps](WINDOWS-ACCEPTANCE.md) [Vault Desktop releases](https://github.com/KohakuKirisame/Aevotum/releases)

## Watch assets and check account authority

1. Obtain a header checkpoint through an independent trusted source. **Wallet → Load checkpoint** reads its network, chain ID, genesis digest, header height and AppHash. In the N1 tools, `n1-comet wallet-checkpoint INDEPENDENT_PIN NEW_MANIFEST` converts an existing authenticated header pin to this JSON format.
2. Enter the complete 96-character lowercase account address and choose **Verify account proof** to open its `.avproof`. The app checks both the network metadata and that exact account’s state at the block immediately preceding the pinned header. It reports either a proven absence or the account’s native balance, spending policy, authorization epoch and recovery status. A matching policy opening reveals the payment and recovery thresholds. Expand either participant list to inspect its public key fingerprints and required signature algorithms.
3. Select an entry under **Accounts at this checkpoint** to read its full address, payment policy digest, nonce, recovery commitment and any pending frozen recovery. To approve a payment, unlock the encrypted keys listed in the spending policy. Account observations last for this session and apply to the displayed state height. Replacing the checkpoint clears them.
4. To keep an address for later, open **Address book** below the proof button. Enter an optional alias and choose **Save address**. Each record is stored locally in plain text and contains the public network identifier, chain ID, genesis digest, full subject address and alias. Select the entry on a later launch to fill the address field. It shows **Re-verification required** until a matching independent checkpoint and fresh account proof pass. Select a saved entry to update its alias or remove it.

A network operator can package the account and metadata proof bundles with `n1-comet wallet-proof RUSTBIN GENESIS ANCHOR_OR_genesis STATE_HEIGHT SUBJECT META_BUNDLE ACCOUNT_BUNDLE OUT.avproof [AUTHORITY_INTENT.cbor]`. Supply the canonical account creation or recovery intent to include the policy opening for a sender. Transport the proof and obtain the checkpoint independently. For a self-contained synthetic example, run `python3 scripts/desktop_wallet_fixtures.py .local/wallet-example` from the repository root. The generated `subjects.json` identifies the two demonstration addresses.

## Language and appearance

Vault follows the system language and appearance on first launch. Choose **Language** or **Appearance** in either window to update both immediately. The 17 languages are English, Simplified and Traditional Chinese, French, German, Russian, Japanese, Arabic, Spanish, Korean, Dutch, Danish, Norwegian Bokmål, Swedish, Finnish, Italian and Ukrainian. Arabic uses right-to-left layout. Addresses, digests and confirmation words retain their protocol spelling. Quoted documents and exported reports retain their original content. Native file dialogs use localized captions and the operating system’s standard controls.

## Prepare and sign an N1 transfer

1. Verify the sender and recipient at the same checkpoint. The sender needs an active account and its spending policy opening. In **Wallet → Transfer**, select both addresses, enter an integer amount in base units of native test asset 0, and choose the last valid block height. The transfer fee is one base unit.
2. Choose **Prepare transfer** and compare the unsigned intent ID. Open **Signing and recovery → Sign N1 transfer**, add the encrypted spending keys for the required participants, and select **Review operation**. Check the full addresses, amount, fee, epoch, nonce, validity window and intent ID.
3. Enter the confirmation word, choose a new output file, and unlock each key in the system password dialog. The resulting `.n1tx` contains the signed transaction for a separate network submission. The wallet verifies balances at a supplied historical checkpoint. A later account change can affect whether the network accepts the payment.

## Open a file

1. Open **Verification** and choose **Evidence verification** or **Request review**, then **Browse** for a single `.evidence` or `.avreq` file.
2. Enter the trusted genesis and expected endpoint from an independent record, or choose **Load JSON**. The checkpoint file has exactly two string fields, `trusted_genesis` and `expected_endpoint`. The latter has the form `event_count:height:execution_digest`. Both digests use 96 lowercase hex characters.
3. Choose **Verify evidence** or **Inspect request**. Evidence results show the eight checks, the verified height or the rejection stage. Requests show the reconstructed intent, fee, authority and exchange fingerprint.
4. For an evidence result, choose **Export report** and a new `.json` filename. Accepted and rejected results both use the frozen VerificationReport v1 schema. Counts and heights are decimal strings. The native host writes the exact SDK report and refuses to replace an existing file.

To try the public recovery sample, run `python3 scripts/preview_reports.py --output .local/preview` from the repository root on macOS or Linux. Open `.local/preview/histories/recovery.evidence`. The independently recorded synthetic genesis and recovery endpoint are in the [public fixture catalog](../../crates/evidence/tests/fixtures/reports/cases.json). The accepted sample ends at height 31 with 18 events. A production checkpoint must come from a source you trust independently of the submitted file.

## Read the three verification views

| View | What you can check |
| --- | --- |
| Request review | Inspect the recipient and amount or the proposed recovery target, the current epoch, sequence, fees, validity window and required algorithms per member. Expand the target policies, chain context and canonical English review for full fingerprints. This is a proposal for a separate signer. |
| Evidence verification | Read the eight verification checks, input digest, trusted genesis, expected endpoint, verified height, scope and freshness. A rejection includes its native stage and reason, with the event index and ledger cause when available. Exporting saves the frozen VerificationReport v1. |
| History timeline | Switch from evidence without reopening the file. Filter operations, rejected attempts or all events, including height advances. Expand a row for its subject, receipt and intent digests. Epochs and authority status come from replayed account state on each side of the event. A rejected bundle supplies no timeline. |

The N0 evidence profile is `local-replay-v1`. Its signature scope covers genesis and accepted operations. A standalone `aevotum crypto verify` success has scope `signature_primitive_only`. The two have separate entry points.

To compare an evidence file outside the GUI, run `aevotum evidence report FILE GENESIS ENDPOINT` for the diagnostic report or `aevotum evidence history FILE GENESIS ENDPOINT` for the report and timeline. The public Rust SDK exposes `evidence::inspect(ReportInput::Bytes(bytes), genesis, endpoint)`. The history entry points compute the timeline in the same verification pass and check the caller’s endpoint before returning any events.

## Sign and recover offline

1. Open **Signing and recovery**. For an agreement, choose the first party, the second party, or the fee sponsor. Select the `.agreq`, independent checkpoint JSON, encrypted `.agdoc` and the selected member's encrypted `.avkey` packages. A dual-suite member needs both keys.
2. Enter the document password and choose **Review operation**. Compare the signed document and attachment digests, roles, subjects, round, previous record, signing epochs, validity and exact fee. Enter the displayed confirmation word and the password for each key. **Approve and save** creates a new `.agsig`.
3. Exchange the responses as files. **Register agreement** takes the proposal, checkpoint and all party and sponsor responses. Save the new `.agledger` and use **Save new checkpoint** to record its verified endpoint independently.
4. To sign a payment or recovery, select the appropriate `.avreq`, N0 checkpoint and that member's bound keys. **Sign a payment** and **Sign recovery request** produce public `.avsig` files. For **Start recovery**, collect the recovery quorum and save the resulting pending `.evidence` plus its own checkpoint.
5. For **Complete frozen recovery**, select that pending evidence and its separately saved checkpoint. Enter the local completion height and review the frozen target, subject, old epoch and reserved fee. Select the subject explicitly if several are pending. The native reducer enforces the delay and installs the previously accepted target.

Custody commands are granted only to the local custody window. Native file pickers control the paths; outputs require new filenames. Input changes invalidate a review. Rust checks encrypted key headers and KDF cost before unlocking. For N0 requests and agreements, masked local WebView fields pass passwords to Rust for one operation and clear the controls. N1 transfers use a separate system dialog for each encrypted key. Provider keys stay in Rust, and neither credentials nor private openings are written by the app. A decrypted document opening lives in the native review ticket until consent, replacement or cancellation. **Clear session** discards the selection and pending authorization.

On Unix, restore encrypted keys with owner-only permissions. On Windows, use an NTFS file owned by the current account and grant access only to that account, SYSTEM and local Administrators. The native host checks the selected file and rejects reparse points. Passwords and key bytes are never sent to the Windows ACL helper. [Agreement file formats and CLI workflow](../../crates/sdk/AGREEMENTS.md)

## Build and run

Use Node.js 24.17.0 with npm, Python 3.11+, and the Rust toolchain pinned at the repository root. macOS requires Xcode Command Line Tools. Windows builds use the x64 MSVC toolchain, Windows SDK and NSIS 3. The first build fetches the pinned Electron release. The compiled Rust service runs separately from the sandboxed renderer.

From the repository root, an end-to-end check builds the native application, runs the test suite and opens the shared React interface in WKWebView on macOS and bundled Chromium on Windows. It creates a new output directory.

```sh
python3 scripts/check_desktop.py --output .local/desktop-check
```

On Windows use `python` in place of `python3`. Both build commands use the committed npm and Cargo locks. The installer and native test record are written to the new output directory.

To run the installed application through its real system dialogs, add `--installed`. Use a fresh interactive user account on macOS ARM64 or Windows x86_64. The macOS test driver uses System Events with the test account's Accessibility permission. Windows uses UI Automation and the Common Item Dialog. The acceptance job installs from the native package, operates the installed binary with a new profile and working directory, and compares each JSON export with the CLI. macOS ejects the image before launching the copy. The Windows test removes its installation after checking it. [Full CI](https://github.com/KohakuKirisame/Aevotum/actions/workflows/ci.yml)

To run the renderer checks separately, use `python3 scripts/check_desktop.py --frontend-only`. React component tests use jsdom and mocked IPC to exercise cancellation, repeated saves, stale results and rejection rendering. Rust command tests exercise the production command functions, error codes, file admission and export with a controlled chooser. The native bridge driver exercises real IPC, WebViews, capabilities and the verifier. A second process reopens the first process’s test directory, selects a saved alias, requires a new checkpoint and proof, and verifies deletion. The installed-app driver uses the shipping executable and the OS file panels. Runtime npm notices are checked against the lockfile and installed package texts. The packaged application also includes the font license, Rust notices and project notices.

## Main review window

The native picker selects one regular file. Rust checks its type and size before review, takes an immutable snapshot, and passes only a handle and basename to the interface. An evidence bundle allows 64 MiB plus its fixed envelope and at most 1,024 events. A Vault request adds the bounded operation, review text and framing. Checkpoints allow 4 KiB. One verification worker runs at a time. Replacing an input invalidates its outstanding review and export handle.

The main window may open the custody window. Its N0 file and review commands are `select_input`, `select_checkpoint`, `review_input` and `export_report`. The N1 proof and transfer commands are `wallet_pin`, `wallet_verify` and `wallet_prepare`. The main window also has `wallet_book_list`, `wallet_book_save` and `wallet_book_remove` for the network-scoped local address book. Their inputs identify accounts and operations. Native file dialogs select the checkpoint and proof files. The presentation command, `set_appearance`, accepts only system, light or dark and targets the invoking window. The local capability specifies each command by name. The CSP confines scripts, styles, fonts and images to bundled assets and connections to the native IPC transport. Generic filesystem, shell, signing, key import and ledger submission have no renderer interface. The offline signing and key-backup workflow is available in the [Vault CLI](../../crates/vault/README.md).

The native acceptance driver runs the production UI, IPC handlers, file admission, export and window permissions. A separate test executable supplies deterministic responses in place of the interactive OS picker. The desktop binary always uses the native dialog. Tests compare accepted and rejected report bytes with the CLI and check that all original inputs retain their SHA-256 digests. [VerificationReport v1 schema](../../crates/evidence/schema/verification-report-v1.json)

The verification-only SDK opens the same payment, recovery and altered `.avreq` files and receives the same external checkpoint as the desktop and CLI. Valid requests produce identical canonical reviews and exchange IDs. All three reject the altered exchange with `REQUEST_MISMATCH`.
