# Aevotum Security Scanner

Generate a CycloneDX JSON cryptography bill of materials (CBOM) for a checkout. The scanner records literal algorithm names with relative paths and line numbers. It reads resolved dependency graphs from Cargo.lock and npm package-lock.json / npm-shrinkwrap.json v2 or v3. A library name such as `ml-kem` identifies a provider family. An identifier such as `MlKem1024` identifies a specific parameter set in source. Neither observation establishes runtime use or product certification.

## Use the GitHub Action

```yaml
name: Cryptography inventory
on: [push, pull_request]
permissions:
  contents: read
jobs:
  cbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd
        with:
          persist-credentials: false
      - id: inventory
        uses: KohakuKirisame/Aevotum@cbom-v1.0.0
        with:
          path: "."
          spec-version: "1.6"
```

The Action downloads a checksum-pinned native scanner on Linux x86_64, macOS ARM64 or Windows x64. It reads the selected checkout as data, writes `cbom.cdx.json` in the runner's temporary directory and uploads an artifact named `cryptography-inventory` to the calling workflow. Set `upload-artifact: "false"` to keep the report on the runner. Subsequent steps can read `steps.inventory.outputs.cbom`. `artifact-name` controls the upload name. There is no API key or external inventory service.

Use `spec-version: "1.7"` for the CycloneDX 1.7 crypto registry family field. Set `include-vendored: "true"` to also inspect source under `vendor`, `node_modules`, `third_party` and `third-party`. The default scans their lockfile declarations. Build/cache directories, hidden directories except `.github`, symlinks and special files are excluded. The scan records coverage and unresolved dependency counts in `metadata.properties`.

## Run locally

Download the scanner ZIP for your runner and use the included executable, or build it from an Aevotum source checkout. [Versioned scanner binaries](https://github.com/KohakuKirisame/Aevotum/releases/tag/sdk-v0.1.0-preview.3)

```sh
cargo build --release --locked -p aevotum-scanner --bin aevotum-cbom
target/release/aevotum-cbom repository . --spec-version 1.7 > repository.cdx.json
```

The same repository command is available as `aevotum scan repository`. To export an existing inventory, run either of the following commands after producing `inventory.json` with `aevotum scan manifest` or `aevotum scan evidence`.

```sh
aevotum scan cbom inventory.json --spec-version 1.6 > policies.cdx.json
aevotum-cbom cbom inventory.json --spec-version 1.7 > policies-1.7.cdx.json
```

Rust callers can use `Inventory::to_cbom` on a fresh observation. Importing an inventory validates its schema, derived findings and digest, and labels provenance as `imported-inventory`. Independent evidence replay remains the source of a verified policy observation. The export records each subject's payment/recovery policy knowledge and its signature algorithms.

## Read the report

- `cryptographic-asset` components describe algorithms, their primitive and known OIDs. Recognized PQ parameter sets include the NIST security category. Version 1.7 also includes recognized standard algorithm families.
- Source-file dependencies point to observed algorithms. Occurrences contain the file and 1-based line. The lexical scanner recognizes exact normalized identifiers, including comments and strings. It emits no matching source lines or key bytes.
- Lockfiles point to their package entries. Package edges represent resolved dependency references. Unmatched references are counted. The source URL from a dependency lock is never copied into the report.
- Supported source extensions include Rust, Python, TypeScript/JavaScript, Java/Kotlin, Swift, PHP, C/C++, Go, C#, Ruby, Scala, Objective-C and Solidity. Reflection, encrypted inputs, runtime provider selection and unsupported package-manager formats require other evidence.
- Repository scans have independent limits of 150,000 directory entries, 64 levels, 16 MiB per supported file and 256 MiB total input. Outputs have a 32 MiB cap. Limit or parse failures return a nonzero exit status before writing a report. The 256 KiB / 64-subject limit applies to manual policy imports.

CI validates both output dialects with the checksum-pinned official JSON schemas and checks reference integrity. [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) · [CycloneDX 1.7](https://cyclonedx.org/docs/1.7/json/) · [SDK parameter selection](../sdk/README.md#cnsa-20-application-parameters)
