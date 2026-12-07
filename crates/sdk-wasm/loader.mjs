// Initialize one copy of the wasm-bindgen module from the trusted build output.
let source, pending;
function hostError(code) {
    return Object.assign(new Error("host/" + code), { stage: "host", code });
}
export async function loadVerifier(bytes) {
    if (typeof globalThis.WebAssembly?.compile !== "function" ||
        typeof BigInt !== "function" || typeof BigInt.asUintN !== "function" ||
        typeof Uint8Array !== "function" || typeof TextEncoder !== "function" || typeof TextDecoder !== "function") {
        throw hostError("UNSUPPORTED_RUNTIME");
    }
    if (!(bytes instanceof Uint8Array)) throw hostError("INVALID_MODULE_BYTES");
    if (pending) {
        if (bytes !== source) throw hostError("ALREADY_INITIALIZED");
        return pending;
    }
    source = bytes;
    pending = (async () => {
        const compiled = await WebAssembly.compile(bytes);
        const api = await import("./aevotum_sdk_wasm.js");
        api.initSync({ module: compiled });
        const { validateCbor, inspectIntent, keyId, registryDigest, genesisDigests, verifySignature, verifyEvidence, checkpointCommitment, verifyAnchoredEvidence } = api;
        return Object.freeze({ validateCbor, inspectIntent, keyId, registryDigest, genesisDigests, verifySignature, verifyEvidence, checkpointCommitment, verifyAnchoredEvidence });
    })();
    try { return await pending; }
    catch {
        source = pending = undefined;
        throw hostError("MODULE_UNAVAILABLE");
    }
}
