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
    let phase = "launch", publicControl = "Vault";
    function axCode(error) {
        const reported = Number(error.errorNumber);
        if (Number.isFinite(reported) && reported !== 0) return reported;
        const match = /\((-\d+)\)/.exec(String(error));
        return match ? Number(match[1]) : 0;
    }
    function staleElement(error) {
        return [-1719, -1728].includes(axCode(error)) ||
            /invalid index|can['’]t get object/i.test(String(error));
    }
    function waitFor(label, read) {
        const deadline = Date.now() + 18000;
        let transient = 0;
        while (Date.now() < deadline) {
            try {
                const value = read();
                if (value) return value;
            } catch (error) {
                if (!staleElement(error)) throw error;
                transient++;
            }
            delay(0.15);
        }
        throw Error("Did not observe " + label + " (phase=" + phase +
            ", control=" + publicControl + ", stale reads=" + transient + ")");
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
    function edit(name, roles = ["AXTextField", "AXTextArea", "AXSecureTextField"], domId) {
        function visit(node) {
            for (const e of node.uiElements()) {
                const role = e.role();
                if (roles.includes(role)) {
                    if (domId) for (const key of ["AXDOMIdentifier", "AXIdentifier"]) {
                        try { if (String(e.attributes.byName(key).value()) === domId) return e; } catch {}
                    }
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
    function panel(kind) {
        // A named specifier remains valid when AppKit reorders its windows.
        for (const name of kind ? [kind] : ["Open", "Save"]) {
            const window = app.windows.byName(name);
            if (window.exists()) return window;
        }
        for (const window of app.windows()) {
            const sheet = window.uiElements().find(e => e.role() === "AXSheet" &&
                (kind ? String(e.name()) === kind : ["Open","Save"].includes(String(e.name()))));
            if (sheet) return sheet;
        }
        return null;
    }
    function panelButton(kind, name) {
        const window = panel(kind);
        if (!window) return null;
        const named = window.buttons.byName(name);
        if (named.exists() && named.enabled()) return named;
        return window.uiElements().find(e =>
            e.role() === "AXButton" && String(e.name()) === name && e.enabled());
    }
    function finishPanel(kind, name) {
        phase = "resolve native " + kind + " panel action";
        publicControl = name;
        const press = waitFor("enabled " + name + " on the settled " + kind + " panel", () => {
            const current = panel(kind);
            if (!app.frontmost() || !current) return null;
            if (current.uiElements().some(child => child.role() === "AXSheet")) return null;
            const button = panelButton(kind, name);
            return button && button.actions.byName("AXPress");
        });
        // Keep the native button action that selects the file even when the
        // filename editor owns Return. Re-resolve reads above, dispatch once,
        // and never retain an indexed element across an animation or delay.
        phase = "press " + name + " on native " + kind + " panel";
        try { press.perform(); }
        catch (error) {
            if (!staleElement(error)) throw error;
            console.log("Native " + kind + "/" + name + " may already have completed; checking dismissal");
        }
        phase = "wait for native " + kind + " panel dismissal";
        waitFor("dismissed " + kind + " panel", () => !panel(kind));
    }
    waitFor("Vault launch", () => app.exists() && app.windows().length);
    app.frontmost = true;
    for (const [action, value] of plan) {
        phase = action;
        publicControl = ["open","save","save_then_unlock","cancel"].includes(action) ? "file panel" :
            (action === "unlock_n1" ? "N1 secure input" : String(value || "").split("|")[0]);
        console.log(action + " " + publicControl);
        try {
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
        } else if (action === "choose_account") {
            const [field, address] = value.split("|");
            if (!["subject","recipient"].includes(field) || !/^[0-9a-f]{96}$/.test(address)) throw Error("Invalid account choice");
            const label = field === "subject" ? "From account" : "To account";
            const group = "transfer-" + field;
            const radio = waitFor(label, () => {
                const el = edit(label + " " + address, ["AXRadioButton"], group + "-" + address);
                return el && el.enabled() && el;
            });
            radio.actions.byName("AXPress").perform();
            waitFor("selected full " + label, () => {
                const el = edit(label, ["AXTextArea","AXTextField"], group + "-selected-address");
                return el && String(el.value()) === address;
            });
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
            try { waitFor("Vault N1 system password dialog", locate); }
            catch (e) { throw Error(String(e) + " (Vault pid=" + argv[0] + ", " + diagnostic + ")"); }
            app.frontmost = true;
            phase = "focus N1 secure input";
            waitFor("focused native Vault secure input", () => {
                const current = locate();
                if (!current || !app.frontmost()) return false;
                if (!current.field.focused()) current.field.focused = true;
                return current.field.focused() && isSecure(current.field);
            });
            phase = "enter public synthetic key password";
            se.keystroke("public-synthetic-demo-passphrase");
            phase = "resolve N1 authorization button";
            publicControl = "OK";
            const confirm = waitFor("focused secure input and enabled OK", () => {
                const current = locate();
                if (!current || !app.frontmost() || !current.field.focused() || !current.confirm.enabled()) return null;
                return current.confirm.actions.byName("AXPress");
            });
            phase = "approve N1 payment once";
            try { confirm.perform(); }
            catch (e) {
                if (!staleElement(e)) throw e;
                // The alert can disappear while AX reports completion. Observe
                // dismissal and the subsequent transaction export, never press again.
                waitFor("dismissed N1 authorization dialog", () => !locate());
            }
        } else if (action === "click") {
            const b = waitFor(value, () => {
                const e = find(value, true);
                return e && e.enabled() && e;
            });
            b.actions.byName("AXPress").perform();
            if(value==="Signing and recovery") inCustody=true;
        } else {
            const requested = action === "open" ? "Open" : action === "cancel" ? null : "Save";
            phase = "locate native file panel";
            const kind = waitFor("native " + (requested || "Open/Save") + " panel", () => {
                const w = panel(requested);
                return w && String(w.name());
            });
            publicControl = kind;
            delay(0.7);
            focused();
            if (action === "cancel") {
                finishPanel(kind,"Cancel");
            } else if (["open","save","save_then_unlock"].includes(action)) {
                const path = action !== "open" ? value.slice(0, value.lastIndexOf("/")) : value;
                phase = "open location sheet in " + kind;
                se.keystroke("g", { using: ["command down", "shift down"] });
                delay(0.4);
                focused();
                phase = "enter fixture location in " + kind;
                se.keystroke(path);
                delay(0.45);
                phase = "submit location in " + kind;
                enter();
                // Let the location sheet close before resolving the main panel.
                delay(0.4);
                finishPanel(kind,kind);
            } else throw Error("Unknown action " + action);
            delay(0.35);
        }
        } catch (error) {
            const code = axCode(error);
            if (code || staleElement(error) || action === "secret" || action === "wrong_secret" ||
                phase === "enter public synthetic key password") {
                throw Error("Vault accessibility action failed (phase=" + phase + ", control=" +
                    publicControl + ", AX=" + (code || "stale element") + ")");
            }
            throw Error(String(error) + " (phase=" + phase + ", control=" + publicControl + ")");
        }
    }
}
