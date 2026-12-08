# Vault Desktop for Windows

The Windows package includes Electron, Chromium, a sealed ASAR and the Rust Vault service. Both windows load the same bundled React build. Local appearance and language preferences synchronize across their shared origin. The public wallet and custody windows have separate native command allowlists.

## Runtime layout

```text
Aevotum Vault.exe
resources/
  app.asar
    package.json
    main.cjs
    preload.cjs
    vault-window.cjs
    host-client.cjs
    dist/index.html
    dist/assets/
  native/aevotum-vault-windows-service.exe
```

The packaged entry accepts a normal Windows launch with no arguments. Chromium stores its profile under `%LOCALAPPDATA%/org.aevotum.vault.desktop/chromium-profile`. The Rust service owns the address book, file pickers, authorization reviews, key material and N1 system password prompt.

The main process binds each command to the sending WebContents, its current top-level frame and its exact local document. Queued work checks this identity again before dispatch and before delivering a result. The bridge validates frame sizes, response IDs and native error codes and caps pending work. Closing the custody window clears its native session. Closing it during a native custody operation ends the host session. [Rust service framing](../src-tauri/WINDOWS-BRIDGE.md)

## Local checks

With the production React assets built, run the protocol and window checks from the repository root. `ELECTRON` is the official runtime executable, including the executable inside Electron.app on macOS. Use a new output directory for each smoke run.

```sh
node --test apps/vault-desktop/tests/host-client.mjs
node apps/vault-desktop/tests/electron/smoke.cjs ELECTRON RUST_SERVICE NEW_OUTPUT_DIRECTORY
```

The smoke launches two real Chromium processes in sequence with the ordinary Rust service. It checks both registered windows, an unregistered window at the same origin, blocked networking, preference synchronization and reopening a public address without cached trust.

The desktop acceptance script also runs the evidence, request, history and custody matrices through a separate synthetic picker process. Its three modes use the corresponding fixture directory and the same production React, preload, window broker and Rust dispatch. The Windows installation check exercises the shipping executable and the system file and password dialogs.

```sh
node apps/vault-desktop/tests/electron/matrix.cjs ELECTRON RUST_SERVICE_PROBE FIXTURE_DIR main
node apps/vault-desktop/tests/electron/matrix.cjs ELECTRON RUST_SERVICE_PROBE FIXTURE_DIR reopen
node apps/vault-desktop/tests/electron/matrix.cjs ELECTRON RUST_SERVICE_PROBE CUSTODY_PLAN_DIR custody
```
