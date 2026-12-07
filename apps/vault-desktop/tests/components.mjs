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
        server: { middlewareMode: true, hmr: false, watch: null },
        appType: "custom",
    });
    ({ Vault } = await server.ssrLoadModule("/src/vault.tsx"));
});
beforeEach(async () => {
    document.body.innerHTML = '<div id="root"></div>';
    localStorage.clear();
    queue = [];
    mockIPC(async (command, args) => {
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
    enqueue("select_input", () => selection("1", "recovery.evidence"));
    await click("Browse");
    enqueue("review_input", () => review("2", report));
    await click("Verify evidence");
}
test("a fresh workspace has no selection or export and a cancelled open leaves it empty", async () => {
    assert.equal(document.querySelector("#theme").value, "system");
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
