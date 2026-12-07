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
    result = {passed:true,browserExample:true,runtime:navigator.userAgent,...await compare(m,files), ...await lifecycle(m,files),
        ...await stale(files.get("spend"))};
} catch (e) { result = {passed:false,error:String(e.stack || e)}; }
await fetch("./result",{method:"POST",body:JSON.stringify(result)});
