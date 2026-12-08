async function reviewViews({
    matrix,
    check,
    until,
    click,
    button,
    preference,
    palette,
    context,
    capture,
}) {
    const pane = () => document.querySelector(".result-pane");
    const source = () =>
        document.querySelector(".worksheet .file strong").textContent;
    const idle = () => document.querySelector("output")?.textContent === "";
    const json = () => {
        const el = document.querySelector("[data-report-json]");
        return el ? JSON.parse(el.textContent) : null;
    };
    const normalize = (x) =>
        Array.isArray(x)
            ? x.map(normalize)
            : x && typeof x === "object"
              ? Object.fromEntries(
                    Object.keys(x)
                        .sort()
                        .map((k) => [k, normalize(x[k])]),
                )
              : x;
    const same = (a, b) =>
        JSON.stringify(normalize(a)) === JSON.stringify(normalize(b));
    const assert = (v, label) => {
        if (!v) throw Error(label);
    };
    async function view(v) {
        document.getElementById("view-" + v).click();
        await until(() => pane().dataset.view === v);
    }
    async function browse(name) {
        await click(button("Replace") ? "Replace" : "Browse");
        await until(
            () =>
                idle() &&
                source() === name &&
                !json() &&
                !document.querySelector("[data-canonical-review]"),
        );
    }
    async function load(c) {
        await click("Load JSON");
        await until(
            () =>
                idle() &&
                document.getElementById("genesis").value ===
                    c.trusted_genesis &&
                document.getElementById("endpoint").value ===
                    c.expected_endpoint,
        );
    }
    function edit(id, value) {
        const field = document.getElementById(id);
        Object.getOwnPropertyDescriptor(
            HTMLInputElement.prototype,
            "value",
        ).set.call(field, value);
        field.dispatchEvent(new Event("input", { bubbles: true }));
    }
    async function snapshot(id) {
        if (!capture) return;
        // An occluded WebView can suspend animation frames while still applying
        // language and theme changes. The capture serializes DOM, never pixels.
        await new Promise((resolve) => setTimeout(resolve, 20));
        window.captureSaved = false;
        document.title = "capture:" + id;
        await until(() => window.captureSaved);
    }
    async function captureView(name) {
        if (!capture) return;
        for (const [lang, code] of [
            ["en", "en"],
            ["zh-Hans", "zh"],
            ["zh-Hant", "hant"],
        ]) {
            await preference("language", lang);
            for (const theme of ["light", "dark"]) {
                await palette(theme);
                await snapshot(name + "-" + code + "-" + theme);
            }
        }
        await preference("language", "en");
        await palette("light");
    }
    async function readRows(expected) {
        const filter = document.querySelector(".history select");
        filter.value = "allEvents";
        filter.dispatchEvent(new Event("change", { bubbles: true }));
        await until(
            () =>
                expected.length === 0 ||
                document.querySelector(".event-list li")?.dataset.index === "0",
        );
        let offset = 0;
        while (offset < expected.length) {
            const rows = Array.from(
                document.querySelectorAll(".event-list li"),
            );
            assert(
                rows.length > 0 && rows.length <= 12,
                "bounded timeline page",
            );
            for (const row of rows) {
                const e = expected[offset++];
                const text = row.textContent;
                assert(
                    row.dataset.index === e.index &&
                        row.dataset.outcome === e.outcome &&
                        row.querySelector(".event-height b").textContent ===
                            e.height,
                    "event position or decision",
                );
                assert(
                    text.includes(e.receipt_digest) &&
                        (!e.subject || text.includes(e.subject)) &&
                        (!e.intent_id || text.includes(e.intent_id)),
                    "event identity",
                );
                assert(
                    (!e.stage || text.includes(e.stage)) &&
                        (e.outcome !== "rejected" || text.includes(e.code)),
                    "historical rejection reason",
                );
                const epoch =
                    e.epoch_before === e.epoch_after
                        ? e.epoch_after
                        : (e.epoch_before ?? "—") +
                          " → " +
                          (e.epoch_after ?? "—");
                if (epoch !== null)
                    assert(
                        row.querySelector(".event-meta b").textContent ===
                            epoch,
                        "observed authority epoch",
                    );
            }
            if (offset < expected.length) {
                await click("Next");
                await until(
                    () =>
                        document.querySelector(".event-list li").dataset
                            .index === expected[offset].index,
                );
            }
        }
    }

    // The reserved host receives no application data. Require the browser's CSP
    // violation, independently of whether a resolver or external network is available.
    let blocked = false;
    const listener = (e) => {
        if (
            e.effectiveDirective === "connect-src" &&
            e.blockedURI.includes("g14-offline.invalid")
        )
            blocked = true;
    };
    document.addEventListener("securitypolicyviolation", listener);
    await fetch("https://g14-offline.invalid/", { credentials: "omit" }).then(
        () => {
            throw Error("external connection succeeded");
        },
        () => {},
    );
    await until(() => blocked);
    document.removeEventListener("securitypolicyviolation", listener);
    check(blocked, "external connection blocked by native-page CSP");
    for (const entry of matrix.evidence) {
        await view("evidence");
        await browse(entry.source);
        if (
            entry.name === "missing-anchor" ||
            entry.name === "invalid-endpoint"
        ) {
            edit("genesis", entry.checkpoint.trusted_genesis);
            edit("endpoint", entry.checkpoint.expected_endpoint);
        } else await load(entry.checkpoint);
        await click("Verify evidence");
        await until(() => json());
        assert(
            same(json(), entry.report),
            "rendered report differs from CLI/SDK: " + entry.name,
        );
        assert(
            pane().dataset.outcome === entry.report.outcome,
            "verdict mismatch",
        );
        if (entry.report.error) {
            assert(
                pane()
                    .querySelector(".reason")
                    .textContent.includes(entry.report.error.code),
                "missing reason",
            );
            const diagnosis = pane().querySelector(".reason").textContent;
            if (entry.report.error.cause)
                assert(
                    diagnosis.includes(entry.report.error.cause),
                    "missing ledger cause",
                );
            if (entry.report.error.event_index !== null)
                assert(
                    diagnosis.includes(entry.report.error.event_index),
                    "missing event index",
                );
            assert(
                !pane().querySelector(".metrics") &&
                    !document.body.textContent.includes("Verified at height"),
                "rejected evidence shown as accepted",
            );
        }
        if (entry.name === "matched") {
            await captureView("evidence");
        }
        await view("history");
        if (entry.history === null) {
            assert(
                !pane().querySelector(".history"),
                "a failed checkpoint released history",
            );
        } else {
            assert(
                pane()
                    .querySelector(".verdict")
                    .textContent.includes(entry.report.as_of_height),
                "historical height",
            );
            if (entry.name === "matched") {
                await captureView("history");
            }
            await readRows(entry.history);
        }
        check(true, "desktop/CLI/SDK evidence and history: " + entry.name);
    }

    await view("request");
    for (const req of matrix.requests) {
        await browse(req.name);
        await click("Load JSON");
        await until(() => idle() && button("Inspect request"));
        await click("Inspect request");
        await until(() => document.querySelector("[data-canonical-review]"));
        assert(
            document.querySelector("[data-canonical-review]").textContent ===
                req.canonical,
            "CLI canonical review",
        );
        const values = Array.from(
            pane().querySelectorAll(".review-fields dd,.metrics b"),
        ).map((x) => x.textContent);
        for (const [name, value] of Object.entries(req.fields)) {
            if (name === "threshold")
                assert(
                    pane()
                        .querySelector(".members strong")
                        .textContent.startsWith(value + " / "),
                    "SDK signing threshold",
                );
            else assert(values.includes(value), "SDK request field " + name);
        }
        assert(values.includes(req.exchange_id), "CLI exchange fingerprint");
        assert(
            pane().querySelector(".members").textContent.includes("ML-DSA-65"),
            "missing algorithm",
        );
        if (req.name === "recovery.avreq") {
            assert(
                pane()
                    .querySelector(".members")
                    .textContent.includes("SLH-DSA-SHA2-192s"),
                "missing required component",
            );
            await captureView("request");
        }
        check(true, "desktop/CLI review and SDK intent/policy: " + req.name);
    }
    await browse("changed.avreq");
    await click("Load JSON");
    await until(() => idle() && button("Inspect request"));
    await click("Inspect request");
    await until(() => pane().dataset.outcome === "rejected");
    check(
        pane()
            .querySelector(".reason")
            .textContent.includes("REQUEST_MISMATCH") &&
            !document.querySelector("[data-canonical-review]"),
        "invalid request clears prior review and shows CLI reason",
    );

    await view("evidence");
    await browse("limit.evidence");
    await click("Load JSON");
    await until(() => idle() && button("Verify evidence"));
    let ticks = 0;
    const interval = setInterval(() => {
        if (
            document
                .querySelector("output")
                .textContent.includes("Checking locally")
        )
            ticks++;
    }, 4);
    const start = performance.now();
    await click("Verify evidence");
    await view("history");
    await until(() => json());
    clearInterval(interval);
    const duration = Math.round(performance.now() - start);
    check(
        ticks > 0 &&
            json().terminal.event_count === "1024" &&
            pane().dataset.view === "history",
        "renderer remains interactive during bounded 1024-event replay",
    );
    await view("evidence");
    await click("Verify evidence");
    await click("Replace");
    await until(() =>
        document.querySelector("output").textContent.includes("cancelled"),
    );
    await browse("truncated.evidence");
    await load(context);
    for (let n = 0; n < 40 && !json(); n++) {
        if (button("Verify evidence")) await click("Verify evidence");
        await new Promise((resolve) => setTimeout(resolve, 50));
    }
    check(
        json()?.outcome === "rejected" &&
            !pane().querySelector(".metrics") &&
            source() === "truncated.evidence",
        "replaced in-flight result cannot overwrite the new selection",
    );
    return {
        events: "1024",
        elapsed_ms: duration,
        timer_ticks_during_review: ticks,
    };
}
