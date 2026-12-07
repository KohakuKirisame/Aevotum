// npm prepack for a source checkout. Installed tarballs already contain these assets.
import { cpSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

const here = fileURLToPath(new URL(".", import.meta.url));
const generated = ["dist", "wasm", "verification-report-v1.schema.json", "LICENSE", "THIRD-PARTY-NOTICES.txt", "RUST-LIBRARY-COPYRIGHT.html"];
if (existsSync(join(here, "src", "client.ts"))) {
    const temp = mkdtempSync(join(tmpdir(), "aevotum-sdk-build-"));
    try {
        const output = join(temp, "build");
        const script = fileURLToPath(new URL("../../scripts/pack_sdk.py", import.meta.url));
        execFileSync(process.env.PYTHON || (process.platform === "win32" ? "python" : "python3"),
            [script, "--output", output], { stdio: "inherit" });
        for (const name of generated) {
            const dest = join(here, name);
            rmSync(dest, {recursive:true, force:true});
            cpSync(join(output, "package", name), dest, {recursive:true});
        }
    } finally { rmSync(temp, {recursive:true, force:true}); }
} else if (!generated.every(name => existsSync(join(here, name)))) {
    throw new Error("Incomplete Aevotum SDK package");
}
