import { loadVerifier } from "./pkg/loader.mjs";

function check(ok, label) {
    if (!ok) throw new Error(label);
}
function equal(actual, expected, label) {
    check(actual === expected, label + " differs");
}
function rejection(error, stage, code, label) {
    equal(error?.stage, stage, label + " stage (" + error + ")");
    equal(error?.code, code, label + " code (" + error + ")");
}
function rejects(call, stage, code, label) {
    try { call(); } catch (error) { rejection(error, stage, code, label); return; }
    throw new Error(label + " unexpectedly succeeded");
}
async function hostRejects(call, code) {
    try { await call(); } catch (error) { rejection(error, "host", code, code); return; }
    throw new Error("expected host rejection " + code);
}
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
const unhex = s => Uint8Array.from(s.match(/../g) ?? [], byte => parseInt(byte, 16));
const sameBytes = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
function offsetView(bytes) {
    const padded = new Uint8Array(bytes.length + 9);
    padded.set(bytes, 5);
    return padded.subarray(5, 5 + bytes.length);
}
export function fixtureNames(m) {
    return [...new Set(["genesis", ...m.encodings.map(x => x.file), ...m.primitive.keys.map(x => x.file),
        ...m.primitive.cases.flatMap(x => x.files), ...m.evidence.map(x => x.file).filter(Boolean)])];
}

function auditImports(module) {
    const allowed = new Set([
        "__wbg_failure", "copySource", "byteLength", "__wbg_intentView",
        "__wbg_new", "__wbg_new_from_slice", "__wbg_length", "__wbg_prototypesetcall", "__wbg_set",
        "__wbg___wbindgen_number_get", "__wbg___wbindgen_throw", "__wbg___wbindgen_jsval_eq",
        "__wbg___wbindgen_is_null", "__wbg___wbindgen_is_bigint", "__wbg___wbindgen_bigint_get_as_i64", "__wbg___wbindgen_memory",
        "__wbindgen_init_externref_table", "__wbindgen_generic_0000000000000001", "__wbindgen_generic_0000000000000002",
    ]);
    const imports = WebAssembly.Module.imports(module);
    for (const { module: path, name, kind } of imports) {
        const family = name.startsWith("__wbg_") ? name.replace(/_[0-9a-f]{16}$/, "") : name;
        check(kind === "function" && allowed.has(family), "unexpected host import " + name);
        check(path === "./aevotum_sdk_wasm_bg.js" ||
            /^\.\/snippets\/aevotum-sdk-wasm-[a-f0-9]+\/src\/host\.js$/.test(path), "unexpected import module " + path);
    }
    const api = WebAssembly.Module.exports(module).filter(x => !x.name.startsWith("__")).map(x => x.name).sort();
    equal(api.join(","), "checkpointCommitment,genesisDigests,inspectIntent,keyId,memory,oversizedEvidenceReport,registryDigest,validateCbor,verifyAnchoredEvidence,verifyEvidence,verifySignature", "WASM exports");
    return imports.map(x => x.name);
}

export async function runMatrix(binary, m, files) {
    const started = performance.now();
    const host = globalThis.WebAssembly;
    try {
        globalThis.WebAssembly = undefined;
        await hostRejects(() => loadVerifier(binary), "UNSUPPORTED_RUNTIME");
    } finally { globalThis.WebAssembly = host; }
    const bigint = globalThis.BigInt;
    try {
        globalThis.BigInt = undefined;
        await hostRejects(() => loadVerifier(binary), "UNSUPPORTED_RUNTIME");
    } finally { globalThis.BigInt = bigint; }
    await hostRejects(() => loadVerifier({}), "INVALID_MODULE_BYTES");
    await hostRejects(() => loadVerifier(Uint8Array.of(0)), "MODULE_UNAVAILABLE");
    const api = await loadVerifier(binary);
    equal(await loadVerifier(binary), api, "repeated initialization");
    await hostRejects(() => loadVerifier(binary.slice()), "ALREADY_INITIALIZED");
    const imports = auditImports(new WebAssembly.Module(binary));
    const { memory } = (await import("./pkg/aevotum_sdk_wasm.js")).initSync();
    const heap = () => memory.buffer.byteLength;
    const memoryBytes = { initial: heap() };
    function evidenceArgs(row, input) {
        const [count, height, digest] = row.endpoint.split(":");
        return [input, unhex(row.anchor), BigInt(count), BigInt(height), unhex(digest)];
    }
    const over = m.evidence.find(x => x.name === "over-bundle-limit");
    api.verifyEvidence(...evidenceArgs(over, new Uint8Array(0)));
    const warm = heap();
    equal(api.verifyEvidence(...evidenceArgs(over, new Uint8Array(over.zeroBytes))), over.report, over.name);
    equal(heap(), warm, "oversize evidence preflight grew linear memory");
    memoryBytes.afterOversize = heap();
    let validIntents = 0;
    for (const { file, cbor, inspect } of m.encodings) {
        const input = offsetView(files.get(file));
        if (cbor === "OK") api.validateCbor(input);
        else rejects(() => api.validateCbor(input), "format", cbor, file);
        if (inspect.error) {
            rejects(() => api.inspectIntent(input), "format", inspect.error, file);
            continue;
        }
        const view = api.inspectIntent(input);
        check(view.canonical instanceof Uint8Array && sameBytes(view.canonical, input), file + " canonical");
        check(view.intentId instanceof Uint8Array, file + " ID type");
        input.fill(0);
        check(sameBytes(view.canonical, files.get(file)), file + " owned bytes");
        equal(hex(view.intentId), inspect.id, file + " intent ID");
        equal(view.diagnosticJson, inspect.json, file + " diagnostic JSON");
        for (const [actual, expected] of [[view.validFromHeight, inspect.from], [view.expiresAtHeight, inspect.until], [view.exactFee, inspect.fee]]) {
            equal(actual, BigInt(expected), file + " bigint");
        }
        validIntents++;
    }
    equal(hex(api.registryDigest()), m.registry, "registry digest");
    const genesis = api.genesisDigests(files.get("genesis"));
    equal(Object.keys(genesis).length, Object.keys(m.genesis).length, "genesis digest count");
    for (const [name, expected] of Object.entries(m.genesis)) equal(hex(genesis[name]), expected, name);
    rejects(() => api.genesisDigests(new Uint8Array(0)), "format", "MALFORMED_ENCODING", "empty genesis");
    rejects(() => api.genesisDigests(new Uint8Array(m.maxIntent + 1)), "format", "RESOURCE_LIMIT", "long genesis");
    for (const { id, file, digest } of m.primitive.keys) {
        equal(hex(api.keyId(id, offsetView(files.get(file)))), digest, file);
        rejects(() => api.keyId(id, files.get(file).subarray(1)), "digest", "INVALID_KEY_LENGTH", file);
    }
    rejects(() => api.keyId(65535, new Uint8Array()), "digest", "UNKNOWN_SUITE", "unknown digest suite");

    const signatures = [];
    for (const { name, suite, files: sources, result } of m.primitive.cases) {
        const args = sources.map(path => offsetView(files.get(path)));
        const start = performance.now();
        if (result === "OK") {
            equal(api.verifySignature(suite, ...args), true, name);
            signatures.push({ suite, publicKeyBytes: args[0].length, signatureBytes: args[3].length, ms: performance.now() - start });
        } else rejects(() => api.verifySignature(suite, ...args), "signature", result, name);
    }
    equal(signatures.length, 2, "both signature families");
    memoryBytes.afterSignatures = heap();

    let boundaryCases = 0;
    const expectBoundary = (call, code, label) => { rejects(call, "boundary", code, label); boundaryCases++; };
    const valid = files.get("spend");
    const detached = new Uint8Array(1);
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    const invalid = [undefined, null, [], {}, valid.buffer, new DataView(valid.buffer), new Int8Array(2),
        new Uint8ClampedArray(2), new Proxy(valid, {}), { [Symbol.toStringTag]: "Uint8Array" }, detached];
    if (typeof SharedArrayBuffer === "function") invalid.push(new Uint8Array(new SharedArrayBuffer(1)));
    if (typeof ArrayBuffer.prototype.resize === "function") {
        const resizable = new ArrayBuffer(16, { maxByteLength: 32 });
        const outside = new Uint8Array(resizable, 8, 8);
        resizable.resize(1);
        invalid.push(outside);
    }
    for (const bytes of invalid) expectBoundary(() => api.inspectIntent(bytes), "INVALID_BYTES", "byte brand");
    const disguised = offsetView(valid);
    Object.defineProperties(disguised, { byteLength: { value: 0 }, byteOffset: { value: 0 }, length: { value: 0 } });
    equal(hex(api.inspectIntent(disguised).intentId), hex(api.inspectIntent(valid).intentId), "view internal slots");
    const pk = files.get(m.primitive.keys[0].file);
    for (const id of [-1, 0.5, 65536, Infinity, NaN, {}, "1", 1n]) {
        expectBoundary(() => api.keyId(id, pk), "INVALID_SUITE_ID", "key suite type");
        expectBoundary(() => api.verifySignature(id, pk, pk, pk, pk), "INVALID_SUITE_ID", "signature suite type");
    }
    const nativeMatch = m.evidence.find(x => x.name === "matched");
    const args = evidenceArgs(nativeMatch, files.get(nativeMatch.file));
    for (const value of [0, Number.MAX_SAFE_INTEGER + 2, -1, NaN, Infinity, "0", null, {}, -1n, 1n << 64n, 1n << 256n]) {
        for (const index of [2, 3]) {
            const replaced = [...args];
            replaced[index] = value;
            expectBoundary(() => api.verifyEvidence(...replaced), typeof value === "bigint" ? "U64_OUT_OF_RANGE" : "INVALID_U64_TYPE", "endpoint u64");
        }
    }
    for (const index of [0, 1, 4]) {
        const replaced = [...args]; replaced[index] = {};
        expectBoundary(() => api.verifyEvidence(...replaced), "INVALID_BYTES", "evidence byte input");
    }
    for (const call of [() => api.keyId(1, {}), () => api.validateCbor({}), () => api.genesisDigests({})]) {
        expectBoundary(call, "INVALID_BYTES", "byte input");
    }
    for (let index = 0; index < 4; index++) {
        const replaced = [pk, pk, pk, pk]; replaced[index] = {};
        expectBoundary(() => api.verifySignature(1, ...replaced), "INVALID_BYTES", "signature byte input");
    }

    // Exercise several arguments aliasing the same WASM memory, after real caller offsets.
    const real = m.primitive.cases.find(x => x.name === "2-valid");
    const sources = real.files.map(name => files.get(name));
    let offset = memory.grow(1) * 65536;
    check(sources.reduce((sum, b) => sum + b.length, 0) <= 65536, "signature alias fixture");
    const copied = sources.map(bytes => {
        const view = new Uint8Array(memory.buffer, offset, bytes.length); view.set(bytes); offset += bytes.length; return view;
    });
    equal(api.verifySignature(real.suite, ...copied), true, "aliased signature views");

    const reports = [];
    for (const row of m.evidence) {
        const input = row.zeroBytes ? new Uint8Array(row.zeroBytes) : offsetView(files.get(row.file));
        const start = performance.now();
        const actual = api.verifyEvidence(...evidenceArgs(row, input));
        const ms = performance.now() - start;
        equal(actual, row.report, row.name + " complete native report");
        const r = JSON.parse(actual);
        reports.push({ name: row.name, bytes: input.length, outcome: r.outcome, asOfHeight: r.as_of_height, error: r.error, ms });
    }
    memoryBytes.afterEvidence = heap();
    check(reports.some(r => r.outcome === "verified" && r.asOfHeight === "18446744073709551615"), "u64 maximum reported losslessly");
    check(reports.some(r => r.error?.event_index === "7"), "indexed replay rejection");
    let limited = false;
    try { memory.grow(8192); } catch (error) { limited = error instanceof RangeError; }
    check(limited, "512 MiB linear-memory cap");
    return { passed: true, encodings: m.encodings.length, validIntents, domainCount: 8,
        primitiveCases: m.primitive.cases.length, signatures, evidenceCases: reports.length,
        verifiedReports: reports.filter(r => r.outcome === "verified").length, reports,
        evidenceStages: [...new Set(reports.map(r => r.error?.stage).filter(Boolean))].sort(), boundaryCases,
        imports, memoryBytes, totalMs: performance.now() - started };
}
