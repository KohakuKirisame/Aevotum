import { initialize, limits, VerificationError } from "@aevotum/sdk";

export function assert(ok, message) { if (!ok) throw new Error(message); }
export async function rejects(work, stage, code) {
    try { await work; } catch (e) {
        assert(e instanceof VerificationError && e.stage === stage && e.code === code, "expected " + stage + "/" + code + ", got " + e);
        return;
    }
    throw new Error("Missing " + stage + "/" + code);
}
const hex = data => Array.from(data, b => b.toString(16).padStart(2, "0")).join("");
const unhex = s => Uint8Array.from(s.match(/../g) ?? [], b => parseInt(b, 16));
export const checkpoint = row => {
    const [count, height, digest] = row.endpoint.split(":");
    return {trustedGenesis: unhex(row.anchor), eventCount: BigInt(count), height: BigInt(height), executionDigest: unhex(digest)};
};
export function names(m) {
    return [...new Set([...m.encodings.map(x=>x.file), ...m.primitive.cases.flatMap(x=>x.files), ...m.evidence.map(x=>x.file).filter(Boolean)])];
}
function slice(bytes) {
    const storage = new Uint8Array(bytes.length + 10);
    storage.set(bytes, 5);
    return storage.subarray(5, 5 + bytes.length);
}
export async function compare(m, files) {
    assert(limits.intentBytes === m.maxIntent && limits.evidenceBytes === m.maxBundle, "native admission caps");
    const pending = initialize();
    assert(initialize() === pending, "initialization must coalesce");
    const api = await pending;
    assert(Object.isFrozen(api) && Object.keys(api).sort().join() === "close,inspectIntent,verifyEvidence,verifySignature", "public surface");
    const started = performance.now();
    try {
        for (const {file,inspect} of m.encodings) {
            const bytes = slice(files.get(file));
            const verification = api.inspectIntent(bytes);
            if (inspect.error) { await rejects(verification, "format", inspect.error); continue; }
            bytes.fill(0);
            const view = await verification;
            assert(hex(view.canonical) === hex(files.get(file)) && hex(view.intentId) === inspect.id &&
                view.diagnosticJson === inspect.json && view.validFromHeight === BigInt(inspect.from) &&
                view.expiresAtHeight === BigInt(inspect.until) && view.exactFee === BigInt(inspect.fee), "intent " + file);
        }
        for (const item of m.primitive.cases) {
            const [publicKey,message,context,signature] = item.files.map(n=>slice(files.get(n)));
            const verification = api.verifySignature({suite:item.suite, publicKey,message,context,signature});
            if (item.result === "OK") assert(await verification === true, item.name);
            else await rejects(verification, "signature", item.result);
        }
        for (const row of m.evidence) {
            const bundle = row.zeroBytes ? new Uint8Array(row.zeroBytes) : slice(files.get(row.file));
            const report = await api.verifyEvidence(bundle, checkpoint(row));
            assert(JSON.stringify(report) === row.report, "complete report " + row.name);
        }
        const row = m.evidence[0], context = checkpoint(row), bundle = files.get(row.file);
        for (const value of [-1n, 1n<<64n, 1n<<256n, Number.MAX_SAFE_INTEGER+2, NaN, "31"]) {
            for (const prop of ["eventCount","height"]) {
                await rejects(api.verifyEvidence(bundle, {...context,[prop]:value}), "boundary",
                    typeof value === "bigint" ? "U64_OUT_OF_RANGE" : "INVALID_U64_TYPE");
            }
        }
        const empty = new Uint8Array(0);
        const detached = new Uint8Array(1);
        structuredClone(detached.buffer,{transfer:[detached.buffer]});
        const invalid = [[],new Int8Array(1),new DataView(empty.buffer),new Proxy(empty,{}),detached];
        if (typeof SharedArrayBuffer !== "undefined") invalid.push(new Uint8Array(new SharedArrayBuffer(1)));
        for (const bytes of invalid) await rejects(api.inspectIntent(bytes),"boundary","INVALID_BYTES");
        const spoof = slice(files.get("spend"));
        Object.defineProperties(spoof, {byteOffset:{value:0},byteLength:{value:999999999},length:{value:0}});
        assert((await api.inspectIntent(spoof)).exactFee === 1n && spoof.buffer.byteLength > 0,"subarray ownership");
        const aborted = AbortSignal.abort();
        await rejects(api.inspectIntent(files.get("spend"),{signal:aborted}),"lifecycle","CANCELLED");
        return {encodings:m.encodings.length,signatures:m.primitive.cases.length,reports:m.evidence.length,
            boundaryChecks:12+invalid.length+1, parityMs:performance.now()-started};
    } finally { api.close(); }
}

export async function lifecycle(m, files) {
    const api = await initialize(), bytes = files.get("spend");
    const row = m.evidence.find(x=>x.name==="at-bundle-limit");
    const bundle = new Uint8Array(row.zeroBytes), ctx = checkpoint(row);
    const before = performance.now();
    let beats = 0, submissionMs = 0;
    const timer = setInterval(()=>{beats++;},2);
    try {
        const realWork = api.verifyEvidence(bundle,ctx);
        submissionMs = performance.now() - before;
        assert(JSON.stringify(await realWork) === row.report, "timed real WASM report");
    } finally { clearInterval(timer); }
    const computeMs = performance.now() - before;
    assert(beats >= 2, "main event loop did not run during bounded SHA3/verification");
    const active = new AbortController(), queued = new AbortController();
    const stopping = rejects(api.verifyEvidence(bundle,ctx,{signal:active.signal}),"lifecycle","CANCELLED");
    await rejects(api.verifyEvidence(bundle,ctx),"resource","QUEUE_BYTES");
    const cancelled = rejects(api.inspectIntent(bytes,{signal:queued.signal}),"lifecycle","CANCELLED");
    const mutable = slice(bytes);
    const kept = [api.inspectIntent(mutable),api.inspectIntent(bytes),api.inspectIntent(bytes)];
    mutable.fill(0);
    await rejects(api.inspectIntent(bytes),"resource","QUEUE_FULL");
    queued.abort();
    await cancelled;
    kept.push(api.inspectIntent(bytes));
    await new Promise(done=>setTimeout(done,5));
    active.abort();
    await stopping;
    assert((await Promise.all(kept)).every(x=>x.exactFee===1n),"replacement worker lost queued input");
    const closing = [api.verifyEvidence(bundle,ctx),api.inspectIntent(bytes)].map(p=>rejects(p,"lifecycle","CLOSED"));
    api.close(); api.close();
    await Promise.all(closing);
    await rejects(api.inspectIntent(bytes),"lifecycle","CLOSED");
    const reopened = await initialize();
    try { assert(reopened !== api && (await reopened.inspectIntent(bytes)).exactFee === 1n,"reopen"); }
    finally { reopened.close(); }
    return {heartbeatTicks:beats,submissionMs,longTaskMs:computeMs,queued:limits.queued,pendingBytes:limits.pendingBytes,
        activeCancelled:true,queuedCancelled:true,queueCountRejected:true,queueBytesRejected:true,closeAndReopen:true};
}
