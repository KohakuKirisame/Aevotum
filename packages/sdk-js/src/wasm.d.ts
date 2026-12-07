declare module "*/wasm/loader.mjs" {
    export function loadVerifier(bytes: Uint8Array): Promise<{
        checkpointCommitment(descriptor: Uint8Array): Uint8Array;
        verifyAnchoredEvidence(bundle: Uint8Array | null, descriptor: Uint8Array, pin: Uint8Array): string;
        inspectIntent(input: Uint8Array): import("./api.js").IntentView;
        verifySignature(suite: number, publicKey: Uint8Array, msg: Uint8Array, ctx: Uint8Array, sig: Uint8Array): true;
        verifyEvidence(bytes: Uint8Array, anchor: Uint8Array, count: bigint, height: bigint, digest: Uint8Array): string;
    }>;
}
declare module "*/wasm/views.js" {
    export function byteLength(value: unknown): number;
    export function byteView(value: Uint8Array): Uint8Array<ArrayBuffer>;
}
