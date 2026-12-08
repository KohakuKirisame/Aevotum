"use strict";

// This separate application is excluded from the shipping ASAR. It drives the bundled React
// views through their production preload, broker and Rust process without a debugging socket.
const {app, BrowserWindow, session} = require("electron");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const {checkLocales} = require("./locales.cjs");
const {configureVaultRuntime, startVault, windowPreferences} = require("../../windows-shell/vault-window.cjs");

const [hostExecutable, output, phase] = process.argv.slice(2);
const profile = path.join(output, "browser-profile");
const nativeHome = path.join(output, "native-profile");
fs.mkdirSync(profile, {recursive: true});
fs.mkdirSync(nativeHome, {recursive: true});
app.setPath("userData", profile);
configureVaultRuntime();
const preload = path.resolve(__dirname, "../../windows-shell/preload.cjs");
const dist = path.resolve(__dirname, "../../dist");
const record = {
    passed: false, phase, platform: process.platform, arch: process.arch,
    electron: process.versions.electron, chromium: process.versions.chrome, cases: [],
};
const entry = {network: "aevotum-n1-" + "2a".repeat(16), chain_id: "2a".repeat(32),
    genesis: "4c".repeat(48), subject: "ab".repeat(48), alias: "Offline demo"};
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
async function wait(name, f) {
    for (let n = 0; n < 180; n++) {
        if (await f()) return;
        await pause(40);
    }
    throw Error("Timed out waiting for " + name);
}
const evaluate = (win, script) => win.webContents.executeJavaScript(script);
function invoke(win, name, input = {}) {
    return evaluate(win, '(async()=>{try{return {ok:true,value:await window.vaultDesktop.invoke(' +
        JSON.stringify(name) + ',' + JSON.stringify(input) + ')}}catch(e){return {ok:false,error:String(e)}}})()');
}
function saved(c) {record.cases.push(c);}
async function denied(win, name, input, code) {
    assert.deepEqual(await invoke(win, name, input), {ok: false, error: code});
}
async function inspectWindow(win, role) {
    await wait(role + " React view", () => evaluate(win, "!!document.querySelector('h1')"));
    const p = win.webContents.getLastWebPreferences();
    record.preferences = Object.fromEntries(["sandbox","contextIsolation","nodeIntegration","devTools","webviewTag"].map(k=>[k,p[k] ?? null]));
    assert.equal(p.sandbox, true, "sandbox");
    assert.equal(p.contextIsolation, true);
    assert.equal(p.nodeIntegration, false);
    // Current Electron exposes DevTools policy through behavior; some releases omit it from getLastWebPreferences.
    if (p.devTools !== undefined) assert.equal(p.devTools, false);
    win.webContents.openDevTools({mode:"detach"});
    await pause(80);
    assert.equal(win.webContents.isDevToolsOpened(),false, "DevTools disabled");
    assert.equal(p.webviewTag, false);
    const globals = await evaluate(win, '({role: window.vaultDesktop?.role, node:typeof require, process:typeof process,' +
        'ipc:typeof ipcRenderer, secure:isSecureContext, api:Object.keys(window.vaultDesktop || {}).sort()})');
    assert.deepEqual(globals, {role, node:"undefined", process:"undefined", ipc:"undefined", secure:true, api:["invoke","role"]});
    saved(role + " sandboxed Chromium renderer and restricted preload");
}
async function run() {
    const controller = await startVault({
        dist, preload, hostExecutable,
        hostEnv: {...process.env, HOME:nativeHome, LOCALAPPDATA:nativeHome},
    });
    const main = controller.main;
    await inspectWindow(main, "main");
    const result = await invoke(main, "wallet_book_list");
    assert.deepEqual(result, {ok:true, value:phase === "save" ? [] : [entry]});
    saved(phase === "save" ? "fresh native Rust address book" : "native Rust public address restored across processes");

    if (phase === "reopen") {
        assert.deepEqual(await evaluate(main,"[document.documentElement.lang,document.documentElement.dir,document.documentElement.dataset.theme]"),
            ["ar","rtl","dark"]);
        await evaluate(main, "document.getElementById('nav-custody').click()");
        await wait("custody reopened in Arabic", async()=> {
            const win=controller.windowFor("custody");
            return !!win && await evaluate(win,"!!document.querySelector('.custody') && document.documentElement.lang==='ar' && document.documentElement.dir==='rtl'");
        });
        saved("language, direction and theme persist after restarting into both windows");
        await wait("saved address in the real renderer", () => evaluate(main, "!!document.querySelector('.book-list button')"));
        await evaluate(main, "document.querySelector('.book-list button').click()");
        assert.equal(await evaluate(main, "document.getElementById('wallet-address').value"), entry.subject);
        assert.equal(await evaluate(main, "!!document.querySelector('.portfolio-amount')"), false);
        assert.equal(await evaluate(main, "document.querySelector('.wallet-panel .primary').disabled"), true);
        await denied(main, "wallet_verify", {subject: entry.subject, language:"en"}, "WALLET_PIN_REQUIRED");
        const removed = await invoke(main, "wallet_book_remove", {entry});
        assert.deepEqual(removed, {ok:true, value:[]});
        saved("reopened renderer restores only a public address and still requires independent trust");
        return;
    }
    const selected = await invoke(main, "wallet_book_save", {entry});
    assert.deepEqual(selected, {ok:true, value:[entry]});
    await denied(main, "custody_clear", {}, "WINDOW_SCOPE");
    await denied(main, "select_input", {kind:"request",path:"unselected.avreq"}, "INVALID_INPUT");
    saved("main scope and native picker boundary");
    const blocked = await evaluate(main, '(async()=>{try{await fetch("https://offline.invalid/");return false}catch{return true}})()');
    assert.equal(blocked,true);
    let received = 0;
    const server = http.createServer((_req,res) => {received++; res.end("local test endpoint");});
    await new Promise((resolve,reject) => {server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
    try {
        await assert.rejects(session.defaultSession.fetch("http://127.0.0.1:"+server.address().port+"/"));
        assert.equal(received,0);
    } finally {await new Promise(resolve=>server.close(resolve));}
    await evaluate(main,'location.assign("app://vault/custody.html");true');
    await pause(80);
    assert.equal(main.webContents.getURL(),"app://vault/index.html");
    saved("session blocks HTTP before a local listener receives it; cross-role document navigation denied");
    assert.equal(await evaluate(main,'window.open("about:blank") === null'),true);
    saved("external fetch and child window denied");
    await evaluate(main, "document.getElementById('nav-custody').click()");
    await wait("authorized custody window", () => !!controller.windowFor("custody"));
    const custody = controller.windowFor("custody");
    await inspectWindow(custody, "custody");
    await denied(custody, "wallet_book_list", {}, "WINDOW_SCOPE");
    assert.deepEqual(await invoke(custody, "custody_clear"),{ok:true,value:null});
    saved("isolated custody scope dispatches only its Rust commands");
    for (const [field, value] of [["language","zh-Hant"],["theme","dark"]]) {
        await evaluate(main, `(()=>{const e=document.getElementById(${JSON.stringify(field)});e.value=${JSON.stringify(value)};e.dispatchEvent(new Event('change',{bubbles:true}));})()`);
    }
    await wait("custody preferences synchronization", () => evaluate(custody,
        "document.documentElement.lang === 'zh-Hant' && document.documentElement.dataset.theme === 'dark'"));
    saved("theme and language synchronized between both local windows");
    record.locales = await checkLocales({main,custody,entry,output,wait,denied});
    saved("all 17 languages reach wallet, verification, signer and the native locale parser");
    const other = new BrowserWindow({show:false,webPreferences:windowPreferences(preload, session.defaultSession)});
    await other.loadURL("app://vault/index.html");
    await inspectWindow(other, "main");
    await denied(other, "wallet_book_list", {}, "WINDOW_SCOPE");
    other.destroy();
    saved("unregistered top-level window denied even at the exact wallet URL with the shipping preload");
    await evaluate(main, "location.hash='workspace'");
    assert.deepEqual(await invoke(main, "wallet_book_list"), {ok:true,value:[entry]});
    saved("keyboard skip target retains valid main-frame identity");
    record.renderer_pids = [main.webContents.getOSProcessId(),custody.webContents.getOSProcessId()];
    assert(record.renderer_pids.every(pid => pid > 0 && pid !== process.pid));
}
run().then(()=>{
    record.passed = true;
    fs.writeFileSync(path.join(output,phase+".json"),JSON.stringify(record,null,2)+"\n");
    app.quit();
}).catch(e=>{
    record.error = e.stack || String(e);
    fs.writeFileSync(path.join(output,phase+".json"),JSON.stringify(record,null,2)+"\n");
    console.error(record.error);
    app.once("before-quit",()=>app.exit(1));
    app.quit();
});
