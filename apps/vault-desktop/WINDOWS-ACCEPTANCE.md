# Manual Windows acceptance

The Windows x64 preview includes Chromium. Download the installer and its SHA-256 list from the same GitHub release. Compare the digest with `Get-FileHash FILE.exe -Algorithm SHA256`. Record the release, digest and Windows version with your results.

1. Install offline into a clean user profile. Open Wallet, Verification, and Signing and recovery. Confirm that the application runs with its bundled renderer. The application executable and the Rust service are under the chosen installation directory.
2. Use a synthetic network. In the source checkout, `python scripts/desktop_wallet_fixtures.py .local/wallet-example` produces proofs and encrypted test keys. Load the independently trusted checkpoint, choose the sender and recipient proofs, and check each balance and height. Save a public address, restart, and verify it again.
3. Choose the verified sender and recipient, confirm their full addresses, and prepare a test transfer. Review the amount and fee in the signing window. Cancel the first export, review again, unlock only the intended test key in the system password dialog and save the signed `.n1tx`. The research network can submit the file and verify its receipt. [Network commands](../../network/n1/README.md)
4. Open valid and altered recovery evidence. Check the recorded height or rejection reason and export the JSON report. Try a second export without overwriting the first one.
5. Switch between Ukrainian and Arabic, the main window and the signing window, and light and dark appearance. Check the direction of the interface, addresses and hashes.

Report the step, expected result and actual result. Keep passwords, private keys, private files and personal account data on your device.
