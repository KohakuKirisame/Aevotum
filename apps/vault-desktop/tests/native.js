async function nativeChecks(context, restricted, matrix, checkViews, capture) {
    const cases = [];
    let step = "startup";
    let responsiveness;
    const invoke = (name, input = {}) =>
        window.__TAURI_INTERNALS__.invoke(name, { input });
    const check = (condition, name) => {
        if (!condition) throw Error(name);
        cases.push(name);
    };
    async function denied(name, input, reason) {
        try {
            await invoke(name, input);
        } catch (error) {
            if (reason && !String(error).includes(reason))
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
            ]) {
                await denied(command, {}, "not allowed");
                cases.push(command);
            }
        } else {
            step = "appearance and language";
            if (!sessionStorage.getItem("test-reloaded")) {
                await preference("language", "zh-Hant");
                await palette("dark");
                sessionStorage.setItem("test-reloaded", "1");
                location.reload();
                return;
            }
            check(
                document.documentElement.lang === "zh-Hant" &&
                    document.documentElement.dataset.theme === "dark",
                "preferences survive reload",
            );
            check(
                document.querySelector("h1").textContent === "離線核驗工作臺",
                "traditional Chinese workspace",
            );
            const light = await palette("light");
            const dark = await palette("dark");
            check(light !== dark, "light and dark palettes");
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
