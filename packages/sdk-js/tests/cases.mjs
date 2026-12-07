import { initialize, limits, VerificationError } from "@aevotum/sdk";
import compatibility from "@aevotum/sdk/compatibility.json" with { type: "json" };

import reportSchema from "@aevotum/sdk/verification-report-v1.schema.json" with { type: "json" };

export function assert(ok, message) { if (!ok) throw new Error(message); }
export async function rejects(work, stage, code) {
    try { await work; } catch (e) {
        assert(e instanceof VerificationError && e.stage === stage && e.code === code, "expected " + stage + "/" + code + ", got " + e);
        assert(compatibility.errors[stage]?.includes(e.code), "undocumented exception " + e.code);
        return e;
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
const digest = async bytes => hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
const utf8 = new TextEncoder();
const decode = new TextDecoder("utf-8", {fatal:true});

function restoredU64(value) {
    if (value !== null) assert(typeof value === "string" && String(BigInt(value)) === value, "lossless decimal u64");
}

async function observeReport(api, row, bundle) {
    const trust = checkpoint(row);
    if (row.name === "matched") {
        const text = `aev1:${row.anchor}:${row.endpoint}:${"03".repeat(32)}`;
        const pin = await api.checkpointCommitment(text);
        assert(hex(pin) === "0e53d8b8621275af8e9d22235c8ff09f8ce260b7e9542cddf1cdede4f3bc70c6d74fe2dd00194c11ea4265d42bbf0431", "external commitment vector");
        const bound = await api.verifyAnchoredEvidence(bundle, text, slice(pin));
        assert(JSON.stringify(bound) === row.report, "anchored native report");
        const changed = pin.slice(); changed[0] ^= 1;
        await rejects(api.verifyAnchoredEvidence(bundle, text, changed), "anchor", "ANCHOR_MISMATCH");
        await rejects(api.checkpointCommitment(text + ":"), "anchor", "INVALID_CHECKPOINT");
    }
    const report = await api.verifyEvidence(bundle, trust);
    const exported = utf8.encode(JSON.stringify(report));
    const repeated = await api.verifyEvidence(bundle, trust);
    const text = decode.decode(exported);
    assert(text === row.report && JSON.stringify(repeated) === text, "repeat export " + row.name);
    const saved = JSON.parse(text);
    assert(JSON.stringify(saved) === text, "restored JSON " + row.name);
    const endpoint = saved.expected_endpoint;
    const terminal = saved.terminal;
    for (const value of [saved.input_bytes, saved.as_of_height, endpoint?.event_count ?? null,
        endpoint?.height ?? null, saved.error?.event_index ?? null, terminal?.height ?? null,
        terminal?.event_count ?? null, ...Object.values(terminal?.budget ?? {}), ...Object.values(saved.counts ?? {})]) {
        restoredU64(value);
    }
    return {sha256: await digest(exported), outcome:saved.outcome, asOfHeight:saved.as_of_height,
        inputDigest:saved.input_digest, eventHead:terminal?.event_head ?? null, error:saved.error};
}

function observeAuthority(samples, reports, encodings) {
    const results = {};
    for (const pair of samples) {
        const honest = reports[pair.history], changed = reports[pair.otherReceipt];
        assert(honest.outcome === "verified" && honest.eventHead === pair.receiptDigest, pair.history);
        assert(changed.outcome === "rejected" && changed.error?.stage === "replay" &&
            changed.error.code === "EVENT_MISMATCH" && changed.error.event_index === pair.index, pair.otherReceipt);
        // Replay exposes its actual operation rejection when a recorded receipt disagrees.
        const cause = changed.error.cause;
        const [stage, code] = cause === null ? [null, "OK"] : cause.split("/");
        const outcome = cause === null ? "accept" : "reject";
        assert(outcome === pair.operation.outcome && code === pair.operation.code &&
            stage === (pair.operation.stage ?? null), pair.case);
        results[pair.case] = {outcome, stage, code, intent:pair.intentFile, canonicalId:encodings[pair.intentFile].intentId ?? null, index:changed.error.event_index, receiptDigest:honest.eventHead};
    }
    return results;
}
function slice(bytes) {
    const storage = new Uint8Array(bytes.length + 10);
    storage.set(bytes, 5);
    return storage.subarray(5, 5 + bytes.length);
}
export async function compare(m, files) {
    assert(reportSchema.properties.report_profile.const === compatibility.schema.profile, "exported report schema");
    assert(limits.intentBytes === m.maxIntent && limits.evidenceBytes === m.maxBundle, "native admission caps");
    const pending = initialize();
    assert(initialize() === pending, "initialization must coalesce");
    const api = await pending;
    assert(Object.isFrozen(api) && Object.keys(api).sort().join() === [...compatibility.verifierMethods].sort().join(), "public surface");
    const started = performance.now();
    const matrix = {fixtures:{}, encodings:{}, signatures:{}, reports:{}, authority:{}};
    try {
        for (const [file, bytes] of files) matrix.fixtures[file] = await digest(bytes);
        for (const {file,inspect} of m.encodings) {
            const bytes = slice(files.get(file));
            const verification = api.inspectIntent(bytes);
            if (inspect.error) {
                const error = await rejects(verification, "format", inspect.error);
                matrix.encodings[file] = {stage:error.stage, code:error.code};
                continue;
            }
            bytes.fill(0);
            const view = await verification;
            matrix.encodings[file] = {canonicalSha256:await digest(view.canonical), intentId:hex(view.intentId),
                diagnosticSha256:await digest(utf8.encode(view.diagnosticJson)), fee:String(view.exactFee),
                from:String(view.validFromHeight), until:String(view.expiresAtHeight)};
            assert(hex(view.canonical) === hex(files.get(file)) && hex(view.intentId) === inspect.id &&
                view.diagnosticJson === inspect.json && view.validFromHeight === BigInt(inspect.from) &&
                view.expiresAtHeight === BigInt(inspect.until) && view.exactFee === BigInt(inspect.fee), "intent " + file);
        }
        for (const item of m.primitive.cases) {
            const [publicKey,message,context,signature] = item.files.map(n=>slice(files.get(n)));
            const verification = api.verifySignature({suite:item.suite, publicKey,message,context,signature});
            if (item.result === "OK") {
                assert(await verification === true, item.name);
                matrix.signatures[item.name] = {suite:item.suite, stage:null, code:"OK"};
            } else {
                const error = await rejects(verification, "signature", item.result);
                matrix.signatures[item.name] = {suite:item.suite, stage:error.stage, code:error.code};
            }
        }
        for (const row of m.evidence) {
            const bundle = row.zeroBytes ? new Uint8Array(row.zeroBytes) : slice(files.get(row.file));
            matrix.reports[row.name] = await observeReport(api, row, bundle);
        }
        matrix.authority = observeAuthority(m.authority, matrix.reports, matrix.encodings);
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
        return {matrix, repeatExports:m.evidence.length, encodings:m.encodings.length,signatures:m.primitive.cases.length,reports:m.evidence.length,
            boundaryChecks:12+invalid.length+1, parityMs:performance.now()-started};
    } finally { api.close(); }
}

export async function lifecycle(m, files) {
    const api = await initialize(), bytes = files.get("spend");
    const row = m.evidence.find(x=>x.name==="at-bundle-limit");
    const bundle = new Uint8Array(row.zeroBytes), ctx = checkpoint(row);
    // Two checkpoint digests are retained for each submission. Admit exactly 80 MiB, then add one byte.
    const first = new AbortController(), second = new AbortController();
    const checkpointBytes = ctx.trustedGenesis.length + ctx.executionDigest.length;
    const remainder = limits.pendingBytes - bundle.length - 2 * checkpointBytes;
    const firstStop = rejects(api.verifyEvidence(bundle, ctx, {signal:first.signal}), "lifecycle", "CANCELLED");
    const secondStop = rejects(api.verifyEvidence(new Uint8Array(remainder), ctx, {signal:second.signal}), "lifecycle", "CANCELLED");
    await rejects(api.inspectIntent(Uint8Array.of(0)), "resource", "QUEUE_BYTES");
    second.abort();
    first.abort();
    await Promise.all([firstStop, secondStop]);
    await api.inspectIntent(bytes); // The replacement worker is ready before timing the next call.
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
        exactPendingBytes:limits.pendingBytes, oneByteOverRejected:true, activeCancelled:true,queuedCancelled:true,queueCountRejected:true,queueBytesRejected:true,closeAndReopen:true};
}
