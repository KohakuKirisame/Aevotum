# Public synthetic VerificationReport fixtures

Run `python3 scripts/preview_reports.py --output .local/n0-preview` from the
repository root to reproduce these JSON documents and their input bundles.
The Rust verifier consumes the same canonical public test operations on every
run. The consumer obtains the genesis digest and expected endpoints from
`cases.json`. These recorded contexts are independent of the received bytes.

`matched.json` and `mismatched.json` refer to the same recovery at height 31.
Only the caller's expected height changes. `historical.json` verifies an earlier
history against its own endpoint. `incomplete.json` checks that shorter history
against the 18-event endpoint. The remaining reports exercise a different
genesis and truncated input. The [JSON Schema](../../../schema/verification-report-v1.json)
defines the wire representation for desktop and WASM consumers.
