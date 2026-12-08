import {test} from "node:test";
import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {PassThrough} from "node:stream";
import host from "../windows-shell/host-client.cjs";

function setup() {
    const child = new EventEmitter();
    child.stdin = new PassThrough();
    child.stdout = new PassThrough();
    child.kill = () => {child.killed = true;};
    const failures = [];
    const client = new host.HostClient(child, code => failures.push(code));
    return {client, child, failures};
}
function response(record) {
    const body = Buffer.from(JSON.stringify(record));
    const header = Buffer.alloc(4);
    header.writeUInt32BE(body.length);
    return Buffer.concat([header, body]);
}
const denied = (job, error) => assert.rejects(job, e => e === error);

test("bridge writes scope outside JSON and rejoins fragmented UTF-8 responses", async () => {
    const {client, child} = setup();
    const job = client.request("custody","custody_clear",{});
    const frame = Buffer.from(child.stdin.read());
    assert.equal(frame.readUInt32BE(), frame.length - 5);
    assert.equal(frame[4],1);
    assert.deepEqual(JSON.parse(frame.subarray(5)),{v:1,id:1,command:"custody_clear",input:{}});
    const reply = response({v:1,id:1,ok:true,value:"已核验"});
    for (const byte of reply) child.stdout.write(Buffer.from([byte]));
    assert.equal(await job,"已核验");
    client.stop();
});
test("bridge rejects excessive pending calls and never dispatches a revoked queued frame", async () => {
    const {client,child} = setup();
    const jobs = Array.from({length:8},(_,n)=>client.request("main","wallet_book_list",{},()=>n!==1));
    const removed = denied(jobs[1],"WINDOW_SCOPE");
    await denied(client.request("main","wallet_book_list",{}),"BUSY");
    for (const id of [1,3,4,5,6,7,8]) {
        const sent = Buffer.from(child.stdin.read());
        assert.equal(JSON.parse(sent.subarray(5)).id,id);
        child.stdout.write(response({v:1,id,ok:true,value:[]}));
    }
    await removed;
    for (const n of [0,2,3,4,5,6,7]) assert.deepEqual(await jobs[n],[]);
    client.stop();
});
test("a reply for another request or a length outside the protocol ends the session", async () => {
    for (const wire of [response({v:1,id:7,ok:true,value:null}),Buffer.from([1,0,0,1]),Buffer.alloc(4)]) {
        const {client,child,failures} = setup();
        const job = denied(client.request("main","wallet_book_list",{}),"HOST_PROTOCOL");
        child.stdout.write(wire);
        await job;
        assert.equal(child.killed,true);
        assert.deepEqual(failures,["HOST_PROTOCOL"]);
    }
});
test("revoked active windows receive no result; oversized requests never enter the pipe",async()=>{
    const {client,child}=setup();
    await denied(client.request("main","select_input",{kind:"x".repeat(65536)}),"RESOURCE_LIMIT");
    assert.equal(child.stdin.read(),null);
    let valid=true;
    const job=denied(client.request("main","wallet_book_list",{},()=>valid),"WINDOW_SCOPE");
    const id=JSON.parse(child.stdin.read().subarray(5)).id;
    valid=false;
    child.stdout.write(response({v:1,id,ok:true,value:["private result"]}));
    await job;
    client.stop();
});
test("an idle service receives EOF and a failed service exit cannot pass the test matrix",async()=>{
    for(const exit of [0,2]){
        const {client,child}=setup();
        const job=client.finish();
        assert.equal(child.stdin.writableEnded,true);
        child.emit("exit",exit);
        if(exit===0) await job;
        else await denied(job,"HOST_FAILURE");
    }
});
