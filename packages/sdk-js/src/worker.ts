import type { ErrorStage, VerificationReport } from "./api.js";
import type { Failure, Operation, Reply, Request, Result } from "./messages.js";
import { loadVerifier } from "../wasm/loader.mjs";

type Raw = Awaited<ReturnType<typeof loadVerifier>>;
type TooLarge = typeof import("../wasm/aevotum_sdk_wasm.js").oversizedEvidenceReport;

function failure(error: unknown, fallback: string): Failure {
    if (error instanceof Error && "stage" in error && "code" in error &&
        ["host", "format", "boundary", "signature", "anchor"].includes(String(error.stage)) &&
        typeof error.code === "string" && /^[A-Z][A-Z0-9_]{0,47}$/.test(error.code)) {
        return { stage: error.stage as ErrorStage, code: error.code };
    }
    return { stage: "host", code: fallback };
}

function execute(raw: Raw, oversized: TooLarge, op: Operation): Result {
    switch (op.kind) {
        case "commitment": return raw.checkpointCommitment(op.descriptor);
        case "anchored": return JSON.parse(raw.verifyAnchoredEvidence(op.bundle, op.descriptor, op.pin)) as VerificationReport;
        case "inspect": return raw.inspectIntent(op.bytes);
        case "signature": return raw.verifySignature(op.suite, op.publicKey, op.message, op.context, op.signature);
        case "evidence": {
            const args = [op.trustedGenesis, op.eventCount, op.height, op.executionDigest] as const;
            const text = op.bundle === null ? oversized(...args) : raw.verifyEvidence(op.bundle, ...args);
            return JSON.parse(text) as VerificationReport;
        }
    }
}

export async function serve(readModule: () => Promise<Uint8Array>, listen: (fn: (r: Request) => void) => void,
    send: (r: Reply, transfer?: ArrayBuffer[]) => void): Promise<void> {
    try {
        const raw = await loadVerifier(await readModule());
        const { oversizedEvidenceReport } = await import("../wasm/aevotum_sdk_wasm.js");
        listen(({ request_id, operation }) => {
            try {
                const value = execute(raw, oversizedEvidenceReport, operation);
                const transfer = typeof value === "object" && "canonical" in value
                    ? [value.canonical.buffer as ArrayBuffer, value.intentId.buffer as ArrayBuffer] : [];
                send({ kind: "result", request_id, value }, transfer);
            } catch (error) {
                send({ kind: "rejected", request_id, error: failure(error, "VERIFICATION_UNAVAILABLE") });
            }
        });
        send({ kind: "ready" });
    } catch (error) {
        send({ kind: "unavailable", error: failure(error, "MODULE_UNAVAILABLE") });
    }
}
