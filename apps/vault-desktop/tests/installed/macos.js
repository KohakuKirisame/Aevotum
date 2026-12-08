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
    function edit(name, roles = ["AXTextField", "AXTextArea", "AXSecureTextField"]) {
        function visit(node) {
            for (const e of node.uiElements()) {
                const role = e.role();
                if (roles.includes(role)) {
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
        } else if (action === "choose") {
            const [label, option] = value.split("|");
            const select = waitFor(label, () => edit(label, ["AXPopUpButton", "AXComboBox"]));
            focused();
            select.actions.byName("AXPress").perform();
            delay(.2);
            focused();
            se.keystroke(option.slice(0, 10));
            delay(.2);
            enter();
        } else if (action === "unlock_n1") {
            const title = "Aevotum · Authorize N1 payment";
            let diagnostic = "windows=0";
            function attribute(node, key) {
                try { return String(node.attributes.byName(key).value() || ""); }
                catch { return ""; }
            }
            function isSecure(node) {
                const role = node.role();
                return role === "AXSecureTextField" ||
                    (role === "AXTextField" && String(node.subrole()) === "AXSecureTextField");
            }
            function locate() {
                const all = app.windows();
                const candidates = all.slice();
                for (const w of all) candidates.push(...w.uiElements().filter(e => e.role() === "AXSheet"));
                let matched = 0, secureCount = 0, confirmCount = 0;
                const modalRoles = new Set();
                for (const w of candidates) {
                    const role = String(w.role()), subrole = String(w.subrole());
                    modalRoles.add(role + "/" + subrole);
                    if (role !== "AXSheet" && subrole !== "AXDialog" && subrole !== "AXSystemDialog") continue;
                    if (attribute(w, "AXIdentifier") !== "aevotum-n1-unlock" &&
                        attribute(w, "AXTitle") !== title && String(w.name()) !== title) continue;
                    matched++;
                    // AppKit can expose the AX cells of the secure field and
                    // button instead of their views. Cells retain the native
                    // roles and button title but may omit the view identifiers.
                    const fields = [], buttons = [];
                    const queue = [w];
                    for (let i = 0; i < queue.length && i < 160; i++) {
                        const node = queue[i], childRole = String(node.role());
                        if (childRole === "AXWebArea") continue;
                        if (isSecure(node)) fields.push(node);
                        if (childRole === "AXButton" && (String(node.name()) === "OK" ||
                                attribute(node, "AXIdentifier") === "aevotum-n1-unlock-confirm")) {
                            buttons.push(node);
                        }
                        queue.push(...node.uiElements());
                    }
                    secureCount += fields.length; confirmCount += buttons.length;
                    if (fields.length === 1 && buttons.length === 1) return {field: fields[0], confirm: buttons[0]};
                }
                diagnostic = "windows=" + all.length + ", matching native dialogs=" + matched +
                    ", secure fields=" + secureCount + ", confirm buttons=" + confirmCount +
                    ", window roles=" + Array.from(modalRoles).sort().join(",");
                return null;
            }
            let prompt;
            try { prompt = waitFor("Vault N1 system password dialog", locate); }
            catch (e) { throw Error(String(e) + " (Vault pid=" + argv[0] + ", " + diagnostic + ")"); }
            app.frontmost = true;
            if (!prompt.field.focused()) prompt.field.focused = true;
            waitFor("focused native Vault secure input", () =>
                app.frontmost() && prompt.field.focused() && isSecure(prompt.field));
            se.keystroke("public-synthetic-demo-passphrase");
            if (!app.frontmost() || !prompt.field.focused()) throw Error("Vault secure input lost focus");
            prompt.confirm.actions.byName("AXPress").perform();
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
            } else if (["open","save","save_then_unlock"].includes(action)) {
                // In a save panel the product already suggests verification-report.json.
                const path =
                    action !== "open"
                        ? value.slice(0, value.lastIndexOf("/"))
                        : value;
                se.keystroke("g", { using: ["command down", "shift down"] });
                delay(0.4);
                focused();
                se.keystroke(path);
                delay(0.45);
                enter();
                const confirm = waitFor("native confirmation", () => nativeButton(action === "open" ? "Open" : "Save"));
                delay(0.4); confirm.actions.byName("AXPress").perform();
            } else throw Error("Unknown action " + action);
            delay(0.35);
        }
    }
}
