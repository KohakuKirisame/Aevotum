# Aevotum native SDK

The C ABI exposes checkpoint commitments and anchored evidence verification implemented by `aevotum-sdk`. All memory crossing the boundary belongs to the caller. The C header specifies byte limits, return codes and buffer ownership. Each operation is synchronous and reentrant. Run expensive verification off UI threads. [Binding and host integration guide](../../packages/README.md)

From a checkout, build a release kit with `python3 scripts/pack_native_sdk.py --target aarch64-apple-darwin --output .local/native-sdk`. Cross-builds require the Rust target and the corresponding platform linker. Mobile kits target iOS ARM64 device/simulator and Android arm64-v8a.
