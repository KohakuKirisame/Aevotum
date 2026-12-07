import { initialize, type VerificationReport, type Checkpoint, type IntentView } from "@aevotum/sdk";
import { initialize as browser } from "@aevotum/sdk/browser";
import { initialize as node } from "@aevotum/sdk/node";
const bytes = new Uint8Array(48);
const ctx: Checkpoint = { trustedGenesis: bytes, executionDigest: bytes, eventCount: 18n, height: 31n };
for (const start of [initialize, browser, node]) {
    const v = await start();
    const intent: IntentView = await v.inspectIntent(bytes);
    const fee: bigint = intent.exactFee;
    const verified: true = await v.verifySignature({suite: 1, publicKey: bytes, signature: bytes, message: bytes, context: bytes});
    const pin: Uint8Array = await v.checkpointCommitment("descriptor");
    const anchored: VerificationReport = await v.verifyAnchoredEvidence(bytes, "descriptor", pin);
    void anchored;
    const report: VerificationReport = await v.verifyEvidence(bytes, ctx);
    if (report.outcome === "verified") { const height: string = report.as_of_height; void height; }
    else { const code: string = report.error.code; void code; }
    // @ts-expect-error The package accepts bigint checkpoints.
    await v.verifyEvidence(bytes, {...ctx, height: 9007199254740992});
    // @ts-expect-error The verify-only surface excludes signing.
    v.sign(bytes);
    // @ts-expect-error The verify-only surface excludes secret import.
    v.importSecret(bytes);
    // @ts-expect-error The verify-only surface excludes RPC.
    v.rpc("submit");
    // @ts-expect-error Diagnostic JSON retains integer strings.
    const n: number = report.expected_endpoint?.height;
    void [fee, verified, n]; v.close();
}
