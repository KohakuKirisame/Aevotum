async function nativeChecks(context, restricted, matrix, checkViews, capture, restart) {
    const cases = [];
    let step = "startup";
    let responsiveness;
    const invoke = (name, input = {}) =>
        window.vaultDesktop ? window.vaultDesktop.invoke(name, input) : window.__TAURI_INTERNALS__.invoke(name, { input });
    const check = (condition, name) => {
        if (!condition) throw Error(name);
        cases.push(name);
    };
    async function denied(name, input, reason) {
        try {
            await invoke(name, input);
        } catch (error) {
            const expected = window.vaultDesktop
                ? ({"not allowed":"WINDOW_SCOPE", "unknown field":"INVALID_INPUT"}[reason] ?? reason)
                : reason;
            if (expected && !String(error).includes(expected))
                throw Error(name + " unexpected rejection: " + error);
            return;
        }
        throw Error(name + " unexpectedly succeeded");
    }
    async function until(f) {
        for (let i = 0; i < 300; i++) {
            const item = f();
            if (item) return item;
            await new Promise((r) => setTimeout(r, 50));
        }
        throw Error(
            "UI timed out: " + document.querySelector("output")?.textContent,
        );
    }
    const button = (text) =>
        [...document.querySelectorAll("button")].find(
            (b) => b.textContent?.includes(text) && !b.disabled,
        );
    const click = async (text) => (await until(() => button(text))).click();
    const select = (kind) => invoke("select_input", { kind });
    const review = (file, checkpoint) =>
        invoke("review_input", { id: file.id, checkpoint });
    async function preference(id, value) {
        const field = document.getElementById(id);
        field.value = value;
        field.dispatchEvent(new Event("change", { bubbles: true }));
        await until(() =>
            id === "theme"
                ? document.documentElement.dataset.theme === value
                : value === "system" || document.documentElement.lang === value,
        );
    }
    let peerSequence = 0;
    async function checkNativePeer() {
        if (!window.expectNativePreferencePeer) return;
        const html = document.documentElement;
        const choice = document.getElementById("language").value;
        const expected = {
            lang: html.lang, dir: html.dir, theme: html.dataset.theme, choice,
            heading: document.getElementById("nav-custody").textContent.trim(),
            stored: choice, storedTheme: html.dataset.theme,
        };
        const deadline = Date.now() + 15000;
        while (Date.now() < deadline) {
            const id = ++peerSequence;
            document.title = "G14.read-peer." + id;
            while (window.nativePeerReading?.id !== id && Date.now() < deadline) {
                await new Promise(resolve => setTimeout(resolve,25));
            }
            const actual = window.nativePeerReading?.state;
            if (window.nativePeerReading?.id === id && actual?.heading &&
                Object.keys(expected).every(key => expected[key] === actual[key])) return;
        }
        throw Error("Custody preference readback: " + JSON.stringify({expected,observed:window.nativePeerReading}));
    }
    async function palette(choice) {
        await preference("theme", choice);
        await invoke("set_appearance", { theme: choice });
        const expected =
            choice === "system"
                ? matchMedia("(prefers-color-scheme: dark)").matches
                    ? "dark"
                    : "light"
                : choice;
        await until(
            () =>
                getComputedStyle(document.documentElement).colorScheme ===
                expected,
        );
        return getComputedStyle(document.documentElement).backgroundColor;
    }
    try {
        await until(() => document.querySelector("h1"));
        if (restricted) {
            for (const command of [
                "select_input",
                "select_checkpoint",
                "review_input",
                "export_report",
                "set_appearance",
                "wallet_pin", "wallet_verify", "wallet_prepare",
                "wallet_book_list", "wallet_book_save", "wallet_book_remove",
            ]) {
                await denied(command, {}, "not allowed");
                cases.push(command);
            }
        } else if (restart) {
            step = "reopen address book in a fresh wallet process";
            await preference("language", "en");
            const saved = await until(() => button("Offline demo"));
            check(saved.textContent.includes("Re-verification required") && !document.querySelector(".portfolio-amount")
                && !document.querySelector(".watch-rows"), "reopened address remains unverified without a balance");
            saved.click();
            await until(() => document.getElementById("wallet-address").value === matrix.wallet.sender);
            check(!button("Verify account proof"), "restored public address supplies no checkpoint");
            await click("Transfer");
            await until(() => document.getElementById("transfer-subject"));
            check(!document.querySelector("#transfer-subject input[type=radio]") && !button("Prepare transfer"),
                "address book alone grants no payment sender");
            await click("Accounts");
            await click("Load checkpoint");
            await until(() => button("Replace checkpoint"));
            check(!document.querySelector(".portfolio-amount"), "loading a fresh pin still requires a proof");
            await click("Verify account proof");
            await until(() => document.querySelector(".portfolio-amount")?.textContent.includes("1,000"));
            check(button("Offline demo")?.textContent.includes("Checked at this checkpoint"),
                "a fresh account proof restores the balance and updates the book status");
            await click("Remove saved address");
            await until(() => !document.querySelector(".book-list button") && button("Save address"));
            check((await invoke("wallet_book_list")).length === 0, "removal persisted through the native address book");
        } else {
            step = "appearance and language";
            if (!sessionStorage.getItem("test-reloaded")) {
                await preference("language", "zh-Hant");
                await palette("dark");
                sessionStorage.setItem("test-reloaded", "1");
                if (window.vaultDesktop) document.title = "G14.reload";
                else location.reload();
                return;
            }
            check(
                document.documentElement.lang === "zh-Hant" &&
                    document.documentElement.dataset.theme === "dark",
                "preferences survive reload",
            );
            check(
                document.querySelector("h1").textContent === "個人錢包",
                "traditional Chinese workspace",
            );
            const languages = [...document.querySelector("#language").options].map(option => option.value);
            check(languages.length === 18, "17 languages plus system preference");
            for (const language of languages.filter(code => code !== "system")) {
                await preference("language", language);
                await checkNativePeer();
                check(document.documentElement.dir === (language === "ar" ? "rtl" : "ltr") &&
                    document.documentElement.scrollWidth <= document.documentElement.clientWidth + 2 &&
                    document.getElementById("wallet-address").dir === "ltr",
                    "live language and layout " + language);
            }
            if (window.expectNativePreferencePeer) {
                await preference("language","en");
                await checkNativePeer();
                const selector=document.getElementById("language");
                for (const language of ["de","ar","ru","es","fi","uk"]) {
                    selector.value=language;
                    selector.dispatchEvent(new Event("change",{bubbles:true}));
                }
                const theme=document.getElementById("theme");
                for (const value of ["light","system","dark","light"]) {
                    theme.value=value;
                    theme.dispatchEvent(new Event("change",{bubbles:true}));
                }
                await until(()=>document.documentElement.lang==="uk" && document.documentElement.dataset.theme==="light");
                await checkNativePeer();
                cases.push("rapid locale changes converge on the final user choice");
            }
            const light = await palette("light");
            const dark = await palette("dark");
            check(light !== dark, "light and dark palettes");
            if (window.expectNativePreferencePeer) {
                await checkNativePeer();
                cases.push("open custody window follows language, direction and theme");
            }
            await palette("system");
            cases.push("system color scheme");
            await preference("language", "system");
            cases.push("system language");
            await preference("language", "en");
            await denied(
                "set_appearance",
                { theme: "light", label: "unprivileged" },
                "unknown field",
            );
            cases.push("theme confined to invoking window");
            step = "wallet proofs and transfer";
            const {sender, recipient, header_height} = matrix.wallet;
            function enter(id, value) {
                const field = document.getElementById(id);
                Object.getOwnPropertyDescriptor(Object.getPrototypeOf(field), "value").set.call(field, value);
                field.dispatchEvent(new Event(field.tagName === "SELECT" ? "change" : "input", {bubbles:true}));
            }
            async function account(id) {
                enter("wallet-address", id);
                await click("Verify account proof");
                await until(() => document.querySelector(".account-details .full-address")?.textContent === id);
            }
            async function captureWallet(name) {
                if (!capture) return;
                const locales = [["en","en"],["zh-Hans","zh"],["zh-Hant","hant"],["ar","ar"],["de","de"]];
                if (window.vaultDesktop) locales.push(["uk","uk"]);
                for (const [language, code] of locales) {
                    await preference("language", language);
                    for (const theme of ["light", "dark"]) {
                        await palette(theme);
                        window.captureSaved = false;
                        document.title = "capture:" + name + "-" + code + "-" + theme;
                        await until(() => window.captureSaved);
                    }
                }
                await preference("language", "en");
                await palette("light");
            }
            check(document.querySelectorAll(".vault-navigation button").length === 3 &&
                !button("Verify account proof"), "three destinations and no unpinned account verification");
            await click("Load checkpoint");
            await until(() => button("Replace checkpoint"));
            await account(sender);
            check(document.querySelector(".account-details").textContent.includes("1 / 1"), "sender policy matched by native proof");
            check(document.querySelector(".account-details").textContent.includes("Recovery participants · 2 / 3") &&
                document.querySelectorAll(".wallet-members")[1]?.textContent.includes("SLH-DSA-SHA2-192s"),
                "native policy opens recovery threshold and required public components");
            const book = document.querySelector("details.book");
            await until(() => !document.getElementById("book-alias").disabled);
            check((await invoke("wallet_book_list")).length === 0, "fresh wallet profile has no saved addresses");
            book.querySelector("summary").click();
            await until(() => book.open);
            enter("book-alias", "Offline demo");
            await click("Save address");
            await until(() => button("Offline demo"));
            check(button("Offline demo").textContent.includes("Checked at this checkpoint"), "saved an explicit public watch alias");
            book.querySelector("summary").click();
            await until(() => !book.open);
            await account(recipient);
            check(document.querySelectorAll(".watch-rows button").length === 2, "two account openings at one independent checkpoint");
            document.querySelector(".watch-rows button").click();
            await until(() => document.querySelector(".account-details .full-address")?.textContent === sender);
            check(document.querySelector(".portfolio-amount")?.textContent.includes("1,000") &&
                document.querySelector(".proven-account").textContent.includes("Verified state height") &&
                document.getElementById("wallet-address").value === sender,
                "selected balance, state height and address agree in the wallet overview");
            await captureWallet("wallet");
            await click("Transfer");
            await until(() => document.getElementById("transfer-subject"));
            for (const [field,id] of [["subject",sender],["recipient",recipient]]) {
                const group = "transfer-" + field;
                const radio = await until(() => document.getElementById(group + "-" + id));
                radio.click();
                await until(() => radio.checked && document.getElementById(group + "-selected-address")?.value === id);
            }
            check(!document.getElementById("transfer-recipient-" + sender), "only distinct verified accounts can be selected");
            enter("transfer-amount", "1");
            enter("transfer-expires_at_height", header_height);
            await click("Prepare transfer");
            await until(() => document.querySelector(".draft-result"));
            check(/^[0-9a-f]{96}$/.test(document.querySelector(".draft-result code").textContent),
                "native transfer preparation produces an unsigned intent identifier");
            await captureWallet("transfer");
            await click("Accounts");
            await until(() => document.getElementById("wallet-address"));
            enter("wallet-address", sender);
            await click("Verify account proof");
            await until(() => document.querySelector("output")?.textContent.includes("WALLET_PROOF_REJECTED"));
            check(!document.querySelector(".account-details") && document.querySelectorAll(".watch-rows button").length === 1,
                "wrong-address proof removes the previous watch");
            await click("Replace checkpoint");
            await until(() => !button("Replace checkpoint"));
            check(!document.querySelector(".watch-rows"), "replacing the trust pin clears all watches");
            await click("Verification");
            step = "shipped interface";
            await click("Browse");
            await until(() =>
                document.body.textContent.includes("recovery.evidence"),
            );
            await click("Load JSON");
            await until(
                () =>
                    document.getElementById("genesis").value ===
                    context.trusted_genesis,
            );
            await click("Verify evidence");
            await until(() =>
                document.body.textContent.includes("Verified at height 31"),
            );
            await preference("language", "zh-Hans");
            await until(() =>
                document.body.textContent.includes("核验通过，高度 31"),
            );
            await click("导出报告");
            await until(
                () =>
                    document.querySelector("output")?.textContent ===
                    "报告已保存。",
            );
            check(
                document.getElementById("genesis").value ===
                    context.trusted_genesis,
                "localized result preserves checkpoint and export",
            );
            await preference("language", "en");
            cases.push("React native verify and export");
            step = "evidence controls";
            const file = await select("evidence");
            check(
                typeof file.bytes === "string" && !("path" in file),
                "bounded opaque selection",
            );
            const matched = await review(file, context);
            const verified = JSON.parse(matched.report);
            check(
                verified.outcome === "verified" &&
                    verified.as_of_height === "31",
                "frozen positive",
            );
            const wrong = {
                ...context,
                expected_endpoint: context.expected_endpoint.replace(
                    ":31:",
                    ":32:",
                ),
            };
            const failed = await review(file, wrong);
            check(
                JSON.parse(failed.report).error.code === "ENDPOINT_MISMATCH",
                "wrong endpoint",
            );
            await denied(
                "export_report",
                { request_id: matched.request_id },
                "STALE_REQUEST",
            );
            cases.push("superseded report denied");
            await invoke("export_report", { request_id: failed.request_id });
            await denied(
                "export_report",
                { request_id: failed.request_id },
                "FILE_EXISTS",
            );
            cases.push("rejected report export", "no overwrite");
            const empty = await review(file, {
                ...context,
                trusted_genesis: "",
            });
            check(
                JSON.parse(empty.report).error.code === "INVALID_ANCHOR",
                "missing anchor",
            );
            const many = await review(file, {
                ...context,
                expected_endpoint: "1025:0:" + "0".repeat(96),
            });
            check(
                JSON.parse(many.report).error.code === "INVALID_EXPECTATION",
                "expected event cap",
            );
            const large = await review(file, {
                ...context,
                expected_endpoint: "18:18446744073709551615:" + "0".repeat(96),
            });
            check(
                JSON.parse(large.report).expected_endpoint.height ===
                    "18446744073709551615",
                "lossless u64",
            );
            step = "admission and isolation";
            await denied(
                "select_input",
                { kind: "evidence", path: "unselected.evidence" },
                "unknown field",
            );
            await denied(
                "review_input",
                { id: "0", checkpoint: context },
                "STALE_REQUEST",
            );
            await denied(
                "select_checkpoint",
                { path: "unselected.json" },
                "unknown field",
            );
            await denied(
                "export_report",
                { request_id: large.request_id, report: "forged" },
                "unknown field",
            );
            cases.push("caller paths and fabricated reports denied");
            await denied(
                "select_input",
                { kind: "evidence" },
                "RESOURCE_LIMIT",
            );
            await denied(
                "review_input",
                { id: file.id, checkpoint: context },
                "NO_SELECTION",
            );
            await denied("select_input", { kind: "evidence" }, "FILE_SCOPE");
            await denied("select_input", { kind: "evidence" }, "CANCELLED");
            cases.push("file size before review", "wrong type", "cancel");
            const events = await select("evidence");
            const capped = JSON.parse((await review(events, context)).report);
            check(
                capped.error.code === "LOG_FORMAT" &&
                    capped.checks.signatures === "not_evaluated",
                "1025 recorded events before signatures",
            );
            const truncated = await select("evidence");
            const bad = JSON.parse((await review(truncated, context)).report);
            check(
                bad.outcome === "rejected" &&
                    bad.checks.signatures === "not_evaluated",
                "truncated evidence",
            );
            step = "requests";
            const req = await select("request");
            const requestContext = await invoke("select_checkpoint");
            const inspected = await review(req, requestContext);
            check(
                inspected.kind === "request" &&
                    inspected.review.includes("Purpose: SPEND") &&
                    inspected.exchange_id.length === 96,
                "canonical request review",
            );
            await denied(
                "export_report",
                { request_id: inspected.request_id },
                "NO_REPORT",
            );
            const recovery = await select("request");
            const inspectedRecovery = await review(recovery, requestContext);
            check(
                inspectedRecovery.purpose === "recovery" &&
                    inspectedRecovery.review.includes("Target digest:") &&
                    typeof inspectedRecovery.fee === "string",
                "recovery request with target proofs",
            );
            const changed = await select("request");
            await denied(
                "review_input",
                { id: changed.id, checkpoint: requestContext },
                "REQUEST_MISMATCH",
            );
            cases.push("altered request", "request cannot export a report");
            await denied("select_checkpoint", {}, "INVALID_CHECKPOINT");
            await denied("select_checkpoint", {}, "RESOURCE_LIMIT");
            cases.push("closed checkpoint schema", "checkpoint size");
            step = "permissions";
            for (const command of [
                "sign",
                "import_key",
                "submit",
                "custody_execute", "custody_review", "custody_select", "custody_checkpoint", "custody_clear",
                "plugin:shell|execute",
                "plugin:fs|read_file",
                "plugin:fs|write_file",
                "plugin:opener|open_url",
                "plugin:webview|create_webview_window",
            ]) {
                await denied(command, {});
                cases.push(command);
            }
            check(
                typeof window.__TAURI__ === "undefined",
                "no global application API",
            );
            const script = document.createElement("script");
            script.textContent = "window.__inlineCheck = 1";
            document.head.append(script);
            script.remove();
            check(!window.__inlineCheck, "CSP blocks inline script");
            step = "G14 native views";
            responsiveness = await checkViews({
                matrix,
                check,
                until,
                click,
                button,
                preference,
                palette,
                context,
                capture,
            });
        }
        window.nativeG14Record = { passed: true, cases, responsiveness };
    } catch (error) {
        window.nativeG14Record = {
            passed: false,
            step,
            message: String(error),
            cases,
        };
    }
    document.title = "G14.done";
}
