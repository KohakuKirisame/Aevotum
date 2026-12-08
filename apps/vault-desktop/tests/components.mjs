import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { after, afterEach, before, beforeEach, test } from "node:test";
import { JSDOM } from "jsdom";
import { createServer } from "vite";
import { act, createElement } from "react";
import { mockIPC, clearMocks } from "@tauri-apps/api/mocks";

const reports = new URL(
    "../../../crates/evidence/tests/fixtures/reports/",
    import.meta.url,
);
const matched = JSON.parse(
    await readFile(new URL("matched.json", reports), "utf8"),
);
const truncated = JSON.parse(
    await readFile(new URL("truncated.json", reports), "utf8"),
);
const selection = (id, name) => ({ id, name, bytes: "28", kind: "evidence" });
const review = (id, report) => ({
    kind: "evidence",
    request_id: id,
    report: JSON.stringify(report),
    history: report.outcome === "verified" ? "[]" : null,
});
let server, Vault, dom, root, queue;

before(async () => {
    dom = new JSDOM("<!doctype html><html><body></body></html>", {
        url: "https://tauri.localhost",
    });
    for (const key of [
        "window",
        "document",
        "navigator",
        "localStorage",
        "HTMLElement",
        "HTMLInputElement",
        "Event",
    ]) {
        Object.defineProperty(globalThis, key, {
            configurable: true,
            value: key === "window" ? dom.window : dom.window[key],
        });
    }
    globalThis.IS_REACT_ACT_ENVIRONMENT = true;
    server = await createServer({
        server: { middlewareMode: true, hmr: false, ws: false, watch: null },
        appType: "custom",
    });
    ({ Vault } = await server.ssrLoadModule("/src/vault.tsx"));
});
beforeEach(async () => {
    document.body.innerHTML = '<div id="root"></div>';
    localStorage.clear();
    queue = [];
    mockIPC(async (command, args) => {
        if (command === "wallet_book_list" && queue[0]?.command !== command) return [];
        const item = queue.shift();
        assert.equal(command, item?.command);
        if (item.input) assert.deepEqual(args.input, item.input);
        return item.reply();
    });
    const { createRoot } = await import("react-dom/client");
    root = createRoot(document.querySelector("#root"));
    await act(() => root.render(createElement(Vault)));
});
afterEach(async () => {
    await act(() => root.unmount());
    clearMocks();
    assert.equal(queue.length, 0, "every queued command must be consumed");
});
after(async () => {
    await server.close();
    dom.window.close();
});
const enqueue = (command, reply, input) =>
    queue.push({ command, reply, input });
const button = (prefix) =>
    Array.from(document.querySelectorAll("button")).find((b) =>
        b.textContent.trim().startsWith(prefix),
    );
async function click(prefix) {
    const b = button(prefix);
    assert.ok(b && !b.disabled, prefix);
    await act(() => {
        b.click();
    });
}
async function load(report = matched) {
    await click("Verification");
    enqueue("select_input", () => selection("1", "recovery.evidence"));
    await click("Browse");
    enqueue("review_input", () => review("2", report));
    await click("Verify evidence");
}
test("a fresh workspace has no selection or export and a cancelled open leaves it empty", async () => {
    assert.equal(document.querySelector("#theme").value, "system");
    await click("Verification");
    assert.equal(button("Verify evidence").disabled, true);
    enqueue("select_input", () => Promise.reject("CANCELLED"));
    await click("Browse");
    assert.match(document.querySelector("output").textContent, /cancelled/i);
    assert.equal(button("Verify evidence").disabled, true);
    assert.equal(button("Export report"), undefined);
});
test("cancelling save keeps the reviewed report available and repeated export uses its native ticket", async () => {
    await load();
    assert.match(document.querySelector(".verdict").textContent, /31/);
    const input = { request_id: "2", language: "en" };
    enqueue("export_report", () => Promise.reject("CANCELLED"), input);
    await click("Export report");
    assert.equal(
        document.querySelector("output").textContent,
        "Report export cancelled.",
    );
    for (let i = 0; i < 2; i++) {
        enqueue("export_report", () => undefined, input);
        await click("Export report");
        assert.match(document.querySelector("output").textContent, /saved/i);
    }
});
test("changing a checkpoint clears the visible result and invalidates export in all views", async () => {
    await load();
    const field = document.querySelector("#genesis");
    await act(() => {
        Object.getOwnPropertyDescriptor(
            HTMLInputElement.prototype,
            "value",
        ).set.call(field, "different");
        field.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await click("History timeline");
    assert.equal(button("Export report"), undefined);
    assert.equal(document.querySelector("[data-report-json]"), null);
});
test("a replacement that finishes before an old verification keeps the new selection", async () => {
    await click("Verification");
    enqueue("select_input", () => selection("1", "old.evidence"));
    await click("Browse");
    let finish;
    enqueue(
        "review_input",
        () =>
            new Promise((resolve) => {
                finish = resolve;
            }),
    );
    await click("Verify evidence");
    enqueue("select_input", () => selection("3", "new.evidence"));
    await click("Replace");
    await act(() => {
        finish(review("2", matched));
    });
    assert.equal(
        document.querySelector(".file strong").textContent,
        "new.evidence",
    );
    assert.equal(button("Export report"), undefined);
    enqueue("review_input", () => review("4", truncated));
    await click("Verify evidence");
    assert.equal(
        document.querySelector(".result-pane").dataset.outcome,
        "rejected",
    );
    assert.match(document.querySelector(".reason").textContent, /MALFORMED/);
    await click("History timeline");
    assert.equal(document.querySelector(".event-list"), null);
    assert.deepEqual(
        JSON.parse(document.querySelector("[data-report-json]").textContent),
        truncated,
    );
});

const sender = "a".repeat(96), recipient = "b".repeat(96);
const pin = {network: "wallet-test", chain_id: "c".repeat(96), genesis: "d".repeat(96), header_height: "12", app_hash: "e".repeat(64)};
function account(subject, extra = {}) {
    return {subject, state_height: "11", present: true, balance: "18446744073709551615", reserved_fee: "0",
        spend_nonce: "1", recovery_seq: "2", auth_epoch: "3", status: "active", threshold: 1, participants: 2,
        payment_members: [{participant: "9".repeat(64), keys: [{suite: "ML-DSA-65", key_id: "8".repeat(96)}]}],
        recovery_members: null, recovery_threshold: null, payment_policy: "c".repeat(96), recovery_commitment: "d".repeat(96), ready_height: null, target_digest: null, ...extra};
}
async function setValue(el, value) {
    await act(() => {
        Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), "value").set.call(el, value);
        el.dispatchEvent(new Event(el.tagName === "SELECT" ? "change" : "input", {bubbles: true}));
    });
}
async function choosePin() {
    enqueue("wallet_pin", () => pin, {language: "en"});
    await click("Load checkpoint");
}
async function inspectAddress(id, reply) {
    await setValue(document.querySelector("#wallet-address"), id);
    enqueue("wallet_verify", reply, {subject: id, language: "en"});
    await click("Verify account proof");
}
test("wallet starts empty, preserves verified addresses during navigation, and drops stale proof data on failure", async () => {
    assert.equal(document.querySelector("h1").textContent, "Personal wallet");
    assert.equal(document.querySelectorAll(".vault-navigation button").length, 3);
    assert.ok(button("Verify account proof").disabled);
    await choosePin();
    await inspectAddress(sender, () => account(sender));
    assert.match(document.querySelector(".portfolio-amount").textContent, /18,446,744,073,709,551,615/);
    assert.match(document.querySelector(".account-details").textContent, /keys listed in the spending policy/);
    assert.match(document.querySelector(".wallet-members").textContent, /ML-DSA-65/);
    await click("Verification");
    await click("Wallet");
    assert.equal(document.querySelector(".full-address").textContent, sender);
    await inspectAddress(sender, () => Promise.reject("WALLET_PROOF_REJECTED"));
    assert.match(document.querySelector("output").textContent, /WALLET_PROOF_REJECTED/);
    assert.equal(document.querySelector(".account-details"), null);
    await inspectAddress(recipient, () => account(recipient, {present: false, balance: null, status: "absent"}));
    assert.match(document.querySelector(".account-details").textContent, /Absent at this height/);
    assert.equal(document.querySelector(".portfolio-amount"), null);
    enqueue("wallet_pin", () => Promise.reject("CANCELLED"));
    await click("Replace checkpoint");
    assert.ok(button("Verify account proof").disabled);
    assert.equal(document.querySelector(".watch-rows"), null);
    assert.equal(document.querySelector(".network-name").textContent, "Choose a trusted checkpoint");
});
test("transfer sends exact verified subjects and canonical units to Rust; editing clears the displayed draft", async () => {
    await choosePin();
    await inspectAddress(sender, () => account(sender));
    await inspectAddress(recipient, () => account(recipient, {threshold: null, participants: null}));
    await click("Transfer");
    const options = field => [...document.querySelectorAll("#transfer-" + field + " input[type=radio]")];
    const choose = async (field, id) => {
        const radio = document.getElementById("transfer-" + field + "-" + id);
        await act(() => radio.click());
        assert.equal(radio.checked, true);
        const displayed = document.getElementById("transfer-" + field + "-selected-address");
        assert.equal(displayed.readOnly, true);
        assert.equal(displayed.value, id);
    };
    assert.deepEqual(options("subject").map(r => r.value), [sender], "only accounts with a supplied spending policy can send");
    await choose("recipient", sender);
    await choose("subject", sender);
    assert.deepEqual(options("recipient").map(r => r.value), [recipient], "sender cannot receive its own transfer");
    assert.equal(document.getElementById("transfer-recipient-selected-address"), null, "selecting that sender clears the previous recipient");
    await choose("recipient", recipient);
    const amount = document.getElementById("transfer-amount");
    const expiry = document.getElementById("transfer-expires_at_height");
    await setValue(amount, "001");
    await setValue(expiry, "12");
    assert.ok(button("Prepare transfer").disabled);
    await setValue(amount, "9007199254740993");
    await setValue(expiry, "11");
    assert.ok(button("Prepare transfer").disabled);
    await setValue(expiry, "12");
    enqueue("wallet_prepare", () => ({intent_id: "5".repeat(96)}),
        {subject: sender, recipient, amount: "9007199254740993", expires_at_height: "12"});
    await click("Prepare transfer");
    assert.match(document.querySelector(".draft-result").textContent, /Unsigned transfer/);
    enqueue("open_custody", () => undefined);
    await click("Open signing window");
    await setValue(amount, "2");
    assert.equal(document.querySelector(".draft-result"), null);
});
test("wallet and verification follow Simplified and Traditional Chinese without losing the pin", async () => {
    await choosePin();
    await setValue(document.getElementById("language"), "zh-Hans");
    assert.equal(document.querySelector("h1").textContent, "个人钱包");
    assert.equal(document.querySelector("#network-id").title, pin.network);
    await setValue(document.getElementById("language"), "zh-Hant");
    assert.equal(document.querySelector("h1").textContent, "個人錢包");
    await click("核驗");
    assert.equal(document.querySelector("h1").textContent, "離線核驗工作臺");
});

test("the N1 signer reviews the selected public intent and leaves unlocking to the native dialog", async () => {
    const { Custody } = await server.ssrLoadModule("/src/custody.tsx");
    await act(() => root.render(createElement(Custody)));
    enqueue("custody_clear", () => undefined);
    await click("Sign N1 transfer");
    enqueue("custody_select", () => "sender.avkey", {slot: "n1_key", language: "en"});
    await click("Add encrypted key");
    enqueue("custody_review", () => ({ticket: "fresh-review", confirmation: "SIGN", summary: "Native transfer summary"}),
        {action: "n1_payment", password: "", height: "", subject: ""});
    await click("Review operation");
    assert.equal(document.querySelector("pre").textContent, "Native transfer summary");
    assert.equal(document.querySelector("input[type=password]"), null);
    assert.ok(button("Approve and save").disabled);
    await setValue(document.querySelector("input[aria-label=Confirmation]"), "SIGN");
    enqueue("custody_execute", () => ({state: "transaction_exported", checkpoint: null}),
        {ticket: "fresh-review", answer: "SIGN", passwords: [], language: "en"});
    await click("Approve and save");
    assert.match(document.querySelector("output").textContent, /Signed transaction exported/);
});
test("saved labels restore only addresses; a different network cannot verify a restored address", async () => {
    const entry = {network: pin.network, chain_id: pin.chain_id, genesis: pin.genesis, subject: sender, alias: "Cold"};
    await choosePin();
    await setValue(document.querySelector("#wallet-address"), sender);
    await setValue(document.querySelector("#book-alias"), "Cold");
    enqueue("wallet_book_save", () => [entry], {entry});
    await click("Save address");
    await act(() => root.render(createElement("div")));
    enqueue("wallet_book_list", () => [entry]);
    await act(() => root.render(createElement(Vault)));
    await click("Cold");
    assert.equal(document.querySelector("#wallet-address").value, sender);
    assert.match(document.querySelector(".book-list").textContent, /Re-verification required/);
    assert.equal(document.querySelector(".portfolio-amount"), null);
    assert.ok(button("Verify account proof").disabled);
    await setValue(document.querySelector("#book-alias"), "Archive");
    const updated = {...entry, alias: "Archive"};
    enqueue("wallet_book_save", () => [updated], {entry: updated, expected_alias: "Cold"});
    await click("Save alias");
    enqueue("wallet_pin", () => ({...pin, genesis: "f".repeat(96)}), {language: "en"});
    await click("Load checkpoint");
    assert.ok(button("Verify account proof").disabled);
    assert.match(document.querySelector(".book-error").textContent, /this saved address/);
    enqueue("wallet_book_remove", () => [], {entry: updated});
    await click("Remove saved address");
    assert.equal(document.querySelector(".book-list"), null);
});

test("all offline catalogs share their keys, resolve system locales and switch without restart", async () => {
    const {catalogs, languages, resolveLanguage} = await server.ssrLoadModule("/src/locales.ts");
    assert.equal(languages.length, 17);
    for (const [preferences, expected] of [
        [["zh-HK"],"zh-Hant"],[["zh_Hans_HK"],"zh-Hans"],[["zh-SG"],"zh-Hans"],
        [["no-NO"],"nb"],[["fr-CA"],"fr"],[["xx-ZZ","uk-UA"],"uk"],[["xx-ZZ"],"en"],
    ]) assert.equal(resolveLanguage(preferences),expected);
    const keys = catalog => Object.entries(catalog).flatMap(([s,group])=>Object.keys(group).map(k=>s+"."+k)).sort();
    for(const lang of languages) {
        assert.deepEqual(keys(catalogs[lang]),keys(catalogs.en));
        assert.ok(Object.values(catalogs[lang]).every(group=>Object.values(group).every(v=>typeof v==="string" && v.trim())));
        await setValue(document.getElementById("language"),lang);
        assert.equal(document.documentElement.lang,lang);
        assert.equal(document.documentElement.dir,lang==="ar"?"rtl":"ltr");
        assert.equal(document.querySelector("h1").textContent,catalogs[lang].wallet.title);
        assert.equal(document.getElementById("wallet-address").dir,"ltr");
        assert.equal(document.getElementById("nav-custody").textContent,catalogs[lang].custody.heading);
    }
});

test("a delayed cross-window message rereads the latest stored choice without writing it back", async () => {
    let receiver;
    class TestChannel {
        constructor() {receiver=this;}
        postMessage() {}
        close() {}
    }
    const before = window.BroadcastChannel;
    window.BroadcastChannel = TestChannel;
    try {
        await act(() => root.unmount());
        const {createRoot} = await import("react-dom/client");
        root=createRoot(document.querySelector("#root"));
        await act(() => root.render(createElement(Vault)));
        await setValue(document.getElementById("language"),"es");
        await act(() => receiver.onmessage({data:{key:"language", value:"ar", persisted:true}}));
        assert.equal(document.documentElement.lang,"es");
        assert.equal(document.getElementById("language").value,"es");
        assert.equal(localStorage.getItem("vault.language"),"es");
        await setValue(document.getElementById("theme"),"dark");
        await act(() => receiver.onmessage({data:{key:"theme",value:"light",persisted:true}}));
        assert.equal(document.documentElement.dataset.theme,"dark");
        assert.equal(localStorage.getItem("vault.theme"),"dark");
    } finally {window.BroadcastChannel=before;}
});
