import { initialize, limits } from "@aevotum/sdk/node";
import { checkpointFromText } from "./checkpoint.mjs";
import { readBoundedFile } from "./read-file.mjs";

if (process.argv.length !== 7) throw new Error("Usage: replay.mjs BUNDLE TRUSTED_GENESIS EVENT_COUNT HEIGHT EXECUTION_DIGEST");
const [path, ...fields] = process.argv.slice(2);
const checkpoint = checkpointFromText(...fields);
const bytes = await readBoundedFile(path, limits.evidenceBytes);
const verifier = await initialize();
try {
    const report = await verifier.verifyEvidence(bytes, checkpoint);
    process.stdout.write(JSON.stringify(report));
    if (report.outcome === "rejected") process.exitCode = 1;
} finally { verifier.close(); }
