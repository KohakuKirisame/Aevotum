// JXA drives the installed application's accessibility tree and the standard AppKit panels.
ObjC.import("Foundation");
function run(argv) {
    const se = Application("System Events");
    const app = se.processes.whose({ unixId: Number(argv[0]) })[0];
    const plan = JSON.parse(
        ObjC.unwrap(
            $.NSString.stringWithContentsOfFileEncodingError(
                argv[1],
                $.NSUTF8StringEncoding,
                null,
            ),
        ),
    );
    function waitFor(label, read) {
        const deadline = Date.now() + 18000;
        while (Date.now() < deadline) {
            try {
                const value = read();
                if (value) return value;
            } catch (error) {
                if (
                    error.errorNumber !== -1728 &&
                    !String(error).includes("Can't get object")
                )
                    throw error;
            }
            delay(0.15);
        }
        throw Error("Did not observe " + label);
    }
    let inCustody=false;
    function windows(){
        const all=app.windows();
        if (!inCustody) return all;
        const chosen=all.filter(w => /Signing and recovery/.test(String(w.name())));
        return chosen.length ? chosen : all;
    }
    function find(name, button) {
        function visit(node) {
            const children = node.uiElements();
            const names = node.uiElements.name();
            for (let i = 0; i < children.length; i++) {
                if (
                    String(names[i] || "")
                        .trim()
                        .replace(/…$/, "") === name &&
                    (!button || ["AXButton","AXCheckBox","AXRadioButton","AXToggleButton"].includes(children[i].role()))
                )
                    return children[i];
            }
            for (const child of children) {
                const found = visit(child);
                if (found) return found;
            }
        }
        for (const w of windows()) {
            const result = visit(w);
            if (result) return result;
        }
    }
    function edit(name) {
        function visit(node) {
            for (const e of node.uiElements()) {
                const role = e.role();
                if (role === "AXTextField" || role === "AXTextArea" || role === "AXSecureTextField") {
                    let labels = [];
                    for (const key of ["AXTitle","AXDescription","AXHelp"]) {
                        try { labels.push(String(e.attributes.byName(key).value())); } catch {}
                    }
                    if (labels.includes(name) || String(e.name()) === name) return e;
                }
                const found = visit(e); if (found) return found;
            }
        }
        for (const w of windows()) { const hit=visit(w); if(hit) return hit; }
    }
    function focused() {
        if (!app.frontmost()) throw Error("The Vault window lost focus");
    }
    function enter() {
        focused();
        se.keyCode(36);
    }
    function panel() {
        return (
            app.windows().find((w) => /^(Open|Save)$/.test(String(w.name()))) ||
            null
        );
    }
    waitFor("Vault launch", () => app.exists() && app.windows().length);
    app.frontmost = true;
    for (const [action, value] of plan) {
        console.log(
            action +
                " " +
                (action === "open" || action === "save"
                    ? "fixture"
                    : value || ""),
        );
        if (action === "expect") {
            waitFor(value, () => find(value, false));
        } else if (action === "disabled") {
            waitFor("disabled " + value, () => {
                const e = find(value, true);
                return e && !e.enabled();
            });
        } else if (action === "absent") {
            if (find(value, true)) throw Error("Unexpected button " + value);
        } else if (["type","secret","wrong_secret"].includes(action)) {
            const password = action!=="type";
            const [label, raw] = value.split("|");
            const input = waitFor("editable " + label, () => edit(label));
            if (password && !String(input.subrole()).includes("Secure") && input.role() !== "AXSecureTextField") throw Error("Password field is unmasked");
            input.focused = true;
            delay(.15); focused();
            se.keystroke("a",{using:"command down"});
            se.keystroke(password ? (action==="secret"?"public-synthetic-demo-passphrase":"wrong-synthetic-password") : raw);
            delay(.15);
        } else if (action === "click") {
            const b = waitFor(value, () => {
                const e = find(value, true);
                return e && e.enabled() && e;
            });
            b.actions.byName("AXPress").perform();
            if(value==="Signing and recovery") inCustody=true;
        } else {
            waitFor("native file panel", panel);
            function nativeButton(name) {
                const w = panel();
                if (!w) return null;
                for (const child of w.uiElements()) {
                    if (child.role() === "AXButton" && child.name() === name && child.enabled()) return child;
                }
                return null;
            }
            delay(0.7);
            focused();
            if (action === "cancel") {
                waitFor("Cancel", () => nativeButton("Cancel")).actions.byName("AXPress").perform();
            } else if (action === "open" || action === "save") {
                // In a save panel the product already suggests verification-report.json.
                const path =
                    action === "save"
                        ? value.slice(0, value.lastIndexOf("/"))
                        : value;
                se.keystroke("g", { using: ["command down", "shift down"] });
                delay(0.4);
                focused();
                se.keystroke(path);
                delay(0.45);
                enter();
                const confirm = waitFor("native confirmation", () => nativeButton(action === "save" ? "Save" : "Open"));
                delay(0.4); confirm.actions.byName("AXPress").perform();
            } else throw Error("Unknown action " + action);
            delay(0.35);
        }
    }
}
