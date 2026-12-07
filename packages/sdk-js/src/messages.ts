import type { ErrorStage, IntentView, VerificationReport } from "./api.js";

export type Operation =
    | { kind: "commitment"; descriptor: Uint8Array }
    | { kind: "anchored"; bundle: Uint8Array | null; descriptor: Uint8Array; pin: Uint8Array }
    | { kind: "inspect"; bytes: Uint8Array }
    | { kind: "signature"; suite: number; publicKey: Uint8Array; message: Uint8Array; context: Uint8Array; signature: Uint8Array }
    | { kind: "evidence"; bundle: Uint8Array | null; trustedGenesis: Uint8Array; eventCount: bigint; height: bigint; executionDigest: Uint8Array };
export type Result = Uint8Array | IntentView | true | VerificationReport;
export type Request = { request_id: bigint; operation: Operation };
export type Failure = { stage: ErrorStage; code: string };
export type Reply = { kind: "ready" } | { kind: "unavailable"; error: Failure } |
    { kind: "result"; request_id: bigint; value: Result } | { kind: "rejected"; request_id: bigint; error: Failure };

export interface Port {
    send(request: Request, transfer: ArrayBuffer[]): void;
    terminate(): void | Promise<void>;
    busy?(active: boolean): void;
}
export type Spawn = (receive: (message: Reply) => void, failed: () => void) => Port;
