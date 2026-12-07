import { limits, VerificationError } from "./api.js";
import type { Checkpoint, SignatureInput } from "./api.js";
import type { Operation } from "./messages.js";
import { byteLength, byteView } from "../wasm/views.js";

const empty = new Uint8Array();
const longMessage = new Uint8Array(limits.intentBytes + 1);
const longContext = new Uint8Array(256);

function view(value: Uint8Array, max: number, oversized: Uint8Array): Uint8Array;
function view(value: Uint8Array, max: number, oversized: null): Uint8Array | null;
function view(value: Uint8Array, max: number, oversized: Uint8Array | null) {
    const n = byteLength(value);
    if (n < 0) throw new VerificationError("boundary", "INVALID_BYTES");
    return n > max ? oversized : byteView(value);
}
function u64(value: bigint): bigint {
    if (typeof value !== "bigint") throw new VerificationError("boundary", "INVALID_U64_TYPE");
    if (value < 0n || value > 0xffffffffffffffffn) throw new VerificationError("boundary", "U64_OUT_OF_RANGE");
    return value;
}
export function intent(bytes: Uint8Array): Operation {
    return { kind: "inspect", bytes: view(bytes, limits.intentBytes, longMessage) };
}
export function signature(input: SignatureInput): Operation {
    const suite = input.suite;
    if (!Number.isInteger(suite) || suite < 0 || suite > 65535) throw new VerificationError("boundary", "INVALID_SUITE_ID");
    // All suites reject these lengths before reading content. Rust supplies the decision and precedence.
    return { kind: "signature", suite, publicKey: view(input.publicKey, 1952, empty),
        message: view(input.message, limits.intentBytes, longMessage), context: view(input.context, 255, longContext),
        signature: view(input.signature, 16224, empty) };
}
export function evidence(bytes: Uint8Array, checkpoint: Checkpoint): Operation {
    return { kind: "evidence", bundle: view(bytes, limits.evidenceBytes, null),
        trustedGenesis: view(checkpoint.trustedGenesis, 48, empty), eventCount: u64(checkpoint.eventCount),
        height: u64(checkpoint.height), executionDigest: view(checkpoint.executionDigest, 48, empty) };
}
function descriptorBytes(text: string): Uint8Array {
    if (typeof text !== "string" || text.length > 305 || /[^\x00-\x7f]/.test(text))
        throw new VerificationError("anchor", "INVALID_CHECKPOINT");
    return new TextEncoder().encode(text);
}
export function commitment(text: string): Operation {
    return { kind: "commitment", descriptor: descriptorBytes(text) };
}
export function anchored(bundle: Uint8Array, text: string, pin: Uint8Array): Operation {
    return { kind: "anchored", bundle: view(bundle, limits.evidenceBytes, null),
        descriptor: descriptorBytes(text), pin: view(pin, 48, empty) };
}
export function inputSize(op: Operation): number {
    return Object.values(op).reduce<number>((n, value) => n + (value instanceof Uint8Array ? value.byteLength : 0), 0);
}
// Copy only admitted spans into private buffers. Never transfer the caller's backing buffer.
export function snapshot(op: Operation): ArrayBuffer[] {
    const transfer: ArrayBuffer[] = [];
    for (const [field, value] of Object.entries(op)) {
        if (value instanceof Uint8Array) {
            const copy = new Uint8Array(value);
            Object.assign(op, { [field]: copy });
            transfer.push(copy.buffer);
        }
    }
    return transfer;
}
