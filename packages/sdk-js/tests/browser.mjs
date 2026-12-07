import * as root from "@aevotum/sdk";
import * as browser from "@aevotum/sdk/browser";
import { assert, names, compare, lifecycle, rejects } from "./cases.mjs";

async function stale(bytes) {
    const RealWorker = globalThis.Worker;
    let capture, fault;
    let created = 0, terminated = 0;
    function nextReply() { return new Promise(resolve=>{capture=resolve;}); }
    globalThis.Worker = class {
        constructor(...args) {
            created++;
            this.inner = new RealWorker(...args);
            fault = () => this.onerror(new Event("error"));
            this.inner.onmessage = event => {
                const sink = this.onmessage;
                if (capture && event.data.kind === "result") {
                    const handler = capture; capture = undefined;
                    handler({data:event.data, deliver:data=>sink({data})});
                } else sink(event);
            };
            this.inner.onerror = e=>this.onerror(e);
            this.inner.onmessageerror = e=>this.onmessageerror(e);
        }
        postMessage(...args) { this.inner.postMessage(...args); }
        terminate() { terminated++; this.inner.terminate(); }
    };
    let api;
    try {
        api = await browser.initialize();
        const abort = new AbortController();
        const firstReply = nextReply();
        const first = rejects(api.inspectIntent(bytes,{signal:abort.signal}),"lifecycle","CANCELLED");
        const old = await firstReply;
        abort.abort();
        await first;
        const secondReply = nextReply();
        let settled = false;
        const second = api.inspectIntent(bytes).then(value=>{settled=true;return value;});
        const current = await secondReply;
        assert(old.data.request_id !== current.data.request_id && created===2 && terminated===1,"generation change");
        old.deliver({...old.data, request_id:current.data.request_id});
        current.deliver({...current.data, request_id:old.data.request_id});
        await new Promise(resolve=>setTimeout(resolve,5));
        assert(!settled,"stale worker or mismatched request settled a live call");
        current.deliver(current.data);
        assert((await second).exactFee===1n,"live reply");
        const failed = [api.inspectIntent(bytes),api.inspectIntent(bytes)].map(p=>rejects(p,"host","WORKER_UNAVAILABLE"));
        fault();
        await Promise.all(failed);
        api = await browser.initialize();
        assert((await api.inspectIntent(bytes)).exactFee===1n,"worker failure recovery");
        return {lateGenerationIgnored:true,wrongRequestIdIgnored:true,workerFailureRecovered:true};
    } finally { api?.close(); globalThis.Worker = RealWorker; }
}

async function example(bytes, expected) {
    const frame = document.createElement("iframe");
    const loaded = new Promise((ok, no) => { frame.onload = ok; frame.onerror = no; });
    frame.src = "./node_modules/@aevotum/sdk/examples/browser.html";
    document.body.append(frame);
    try {
        await loaded;
        const doc = frame.contentDocument;
        const output = doc.querySelector("#result");
        const changed = new Promise(resolve => {
            const watch = new MutationObserver(() => { watch.disconnect(); resolve(output.textContent); });
            watch.observe(output, {childList:true, characterData:true, subtree:true});
        });
        const files = new DataTransfer();
        files.items.add(new File([bytes], "spend.cbor"));
        const input = doc.querySelector("input");
        input.files = files.files;
        input.dispatchEvent(new Event("change"));
        assert(await changed === expected, "installed browser file-picker example");
    } finally { frame.remove(); }
}

function observe(element, test) {
    if (test(element.textContent)) return Promise.resolve(element.textContent);
    return new Promise((resolve, reject) => {
        const observer = new MutationObserver(() => {
            if (test(element.textContent)) {
                clearTimeout(timer);
                observer.disconnect();
                resolve(element.textContent);
            }
        });
        const timer = setTimeout(() => { observer.disconnect(); reject(new Error("Demo did not update " + element.id)); }, 15000);
        observer.observe(element, {childList:true, characterData:true, subtree:true});
    });
}

async function replayDemo(m, files) {
    const frame = document.createElement("iframe");
    const loaded = new Promise((ok, no) => { frame.onload = ok; frame.onerror = no; });
    frame.src = "./node_modules/@aevotum/sdk/examples/replay.html?lang=en";
    document.body.append(frame);
    try {
        await loaded;
        const win = frame.contentWindow, doc = frame.contentDocument;
        const el = id => doc.getElementById(id);
        const select = (id, bytes, name) => {
            const dt = new win.DataTransfer();
            dt.items.add(new win.File([bytes], name));
            el(id).files = dt.files;
            el(id).dispatchEvent(new win.Event(id === "archive" ? "change" : "input", {bubbles:true}));
        };
        let downloaded, filename;
        const create = win.URL.createObjectURL.bind(win.URL);
        win.URL.createObjectURL = blob => { downloaded = blob; return create(blob); };
        win.HTMLAnchorElement.prototype.click = function () { filename = this.download; };
        for (const name of ["height-18446744073709551615", "mismatched"]) {
            const row = m.evidence.find(r => r.name === name);
            select("bundle", files.get(row.file), "local.evidence");
            assert(el("save").disabled && !el("report").textContent, "changed input retains an old report");
            [el("count").value, el("height").value, el("digest").value] = row.endpoint.split(":");
            el("anchor").value = row.anchor;
            const report = observe(el("report"), value => value !== "");
            el("verify").requestSubmit();
            assert(JSON.stringify(JSON.parse(await report)) === row.report, "demo report " + name);
            if (name.startsWith("height")) assert(el("outcome").textContent.endsWith("18446744073709551615"), "rendered height");
            else assert(el("outcome").textContent.includes("endpoint/ENDPOINT_MISMATCH"), "rendered refusal");
            el("save").click();
            assert(filename === "verification-report-v1.json" && await downloaded.text() === row.report, "saved Blob bytes");
            const bytes = new Uint8Array(await downloaded.arrayBuffer());
            const matched = observe(el("comparison"), value => value === "Exact match");
            select("archive", bytes, filename);
            await matched;
            bytes[bytes.length - 1] ^= 1;
            const different = observe(el("comparison"), value => value === "Reports differ");
            select("archive", bytes, filename);
            await different;
        }
    } finally { frame.remove(); }
}

let result;
try {
    const read = async url => {
        const response = await fetch(url);
        if (!response.ok) throw new Error("Cannot load test fixture");
        return new Uint8Array(await response.arrayBuffer());
    };
    const m = JSON.parse(new TextDecoder().decode(await read("./data/matrix.json")));
    const files = new Map(await Promise.all(names(m).map(async n=>[n,await read("./data/"+n)])));
    assert(root.initialize === browser.initialize && Object.keys(root).sort().join() === "VerificationError,initialize,limits","browser exports");
    const real = globalThis.Worker;
    try {
        globalThis.Worker = undefined;
        await rejects(root.initialize(),"host","WORKER_UNAVAILABLE");
    } finally { globalThis.Worker = real; }
    await example(files.get("spend"), m.encodings.find(x=>x.file==="spend").inspect.json);
    await replayDemo(m, files);
    result = {passed:true,browserExample:true,replayExample:true,archiveComparison:true,runtime:navigator.userAgent,...await compare(m,files), ...await lifecycle(m,files),
        ...await stale(files.get("spend"))};
} catch (e) { result = {passed:false,error:String(e.stack || e)}; }
await fetch("./result",{method:"POST",body:JSON.stringify(result)});
