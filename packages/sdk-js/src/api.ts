import type { VerificationReport } from "./report.js";
export type { VerificationReport } from "./report.js";

export type ErrorStage = "host" | "boundary" | "format" | "signature" | "resource" | "lifecycle" | "anchor";

export class VerificationError extends Error {
    constructor(readonly stage: ErrorStage, readonly code: string) {
        super(stage + "/" + code);
        this.name = "VerificationError";
    }
}

export interface IntentView {
    readonly canonical: Uint8Array;
    readonly intentId: Uint8Array;
    readonly diagnosticJson: string;
    readonly validFromHeight: bigint;
    readonly expiresAtHeight: bigint;
    readonly exactFee: bigint;
}

export interface SignatureInput {
    readonly suite: number;
    readonly publicKey: Uint8Array;
    readonly message: Uint8Array;
    readonly context: Uint8Array;
    readonly signature: Uint8Array;
}

export interface Checkpoint {
    readonly trustedGenesis: Uint8Array;
    readonly eventCount: bigint;
    readonly height: bigint;
    readonly executionDigest: Uint8Array;
}

export interface VerifyOptions { readonly signal?: AbortSignal }

export interface Verifier {
    inspectIntent(bytes: Uint8Array, options?: VerifyOptions): Promise<IntentView>;
    verifySignature(input: SignatureInput, options?: VerifyOptions): Promise<true>;
    verifyEvidence(bundle: Uint8Array, checkpoint: Checkpoint, options?: VerifyOptions): Promise<VerificationReport>;
    checkpointCommitment(descriptor: string, options?: VerifyOptions): Promise<Uint8Array>;
    verifyAnchoredEvidence(bundle: Uint8Array, descriptor: string, authenticatedCommitment: Uint8Array,
        options?: VerifyOptions): Promise<VerificationReport>;
    close(): void;
}

export const limits = Object.freeze({
    concurrent: 1, queued: 4, pendingBytes: 80 * 1024 * 1024,
    intentBytes: 131072, evidenceBytes: 67109107,
});
