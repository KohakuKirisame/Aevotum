"use strict";

const {app, BrowserWindow, ipcMain, Menu, nativeTheme, protocol, session} = require("electron");
const fs = require("node:fs");
const path = require("node:path");
const {launchHost} = require("./host-client.cjs");

const pages = {main: "app://vault/index.html", custody: "app://vault/custody.html"};
// Only these public commands cross from the respective renderer to the native host.
const inputs = {
    main: {
        select_input: ["kind", "language"], select_checkpoint: ["language"], review_input: ["id", "checkpoint"],
        export_report: ["request_id", "language"], wallet_pin: ["language"], wallet_verify: ["subject", "language"],
        wallet_prepare: ["subject", "recipient", "amount", "expires_at_height"], wallet_book_list: [],
        wallet_book_save: ["entry", "expected_alias"], wallet_book_remove: ["entry"],
        open_custody: [], set_appearance: ["theme"],
    },
    custody: {
        custody_select: ["slot", "language"], custody_review: ["action", "password", "height", "subject"],
        custody_execute: ["ticket", "answer", "passwords", "language"], custody_clear: [],
        custody_checkpoint: ["language"], set_appearance: ["theme"],
    },
};
const csp = [
    "default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self'", "font-src 'self'",
    "connect-src 'none'", "frame-src 'none'", "worker-src 'none'", "object-src 'none'",
    "frame-ancestors 'none'", "form-action 'none'", "base-uri 'none'",
].join("; ");
const types = {js: "text/javascript", css: "text/css", png: "image/png", woff2: "font/woff2", html: "text/html;charset=utf-8"};

function configureVaultRuntime() {
    // Refuse the debugging endpoint before any privileged document or key session exists.
    for (const flag of ["remote-debugging-port", "remote-debugging-pipe", "inspect", "inspect-brk",
        "no-sandbox", "disable-web-security", "load-extension"]) {
        if (app.commandLine.hasSwitch(flag)) throw Error("Unsupported launch option");
    }
    app.enableSandbox();
    app.commandLine.appendSwitch("disable-background-networking");
    app.commandLine.appendSwitch("disable-component-update");
    app.commandLine.appendSwitch("disable-domain-reliability");
    app.commandLine.appendSwitch("force-webrtc-ip-handling-policy", "disable_non_proxied_udp");
    protocol.registerSchemesAsPrivileged([{scheme: "app", privileges: {standard: true, secure: true}}]);
    app.on("web-contents-created", (_event, contents) => {
        contents.setWindowOpenHandler(() => ({action: "deny"}));
        for (const event of ["will-navigate", "will-frame-navigate", "will-redirect", "will-attach-webview"]) {
            contents.on(event, e => e.preventDefault());
        }
        contents.on("will-prevent-unload", e => e.preventDefault());
    });
}

function installResources(ses, dist) {
    const allowed = new Map([
        [pages.main, path.join(dist, "index.html")],
        [pages.custody, path.join(dist, "index.html")],
    ]);
    const assets = path.join(dist, "assets");
    const resource = /^(?:index-[a-zA-Z0-9_-]+\.(?:js|css)|mark(?:-on-dark)?-[a-zA-Z0-9_-]+\.png|dm-sans-[a-zA-Z0-9_-]+\.woff2)$/;
    for (const entry of fs.readdirSync(assets, {withFileTypes: true})) {
        if (entry.isFile() && resource.test(entry.name)) allowed.set("app://vault/assets/" + entry.name, path.join(assets, entry.name));
    }
    ses.protocol.handle("app", async request => {
        const file = allowed.get(request.url);
        if (!file || request.method !== "GET") return new Response(null, {status: 403});
        const data = await fs.promises.readFile(file);
        return new Response(data, {headers: {
            "Content-Type": types[path.extname(file).slice(1)], "Content-Security-Policy": csp,
            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=(), display-capture=(), usb=(), serial=(), hid=()",
        }});
    });
    ses.webRequest.onBeforeRequest((request, respond) => respond({cancel: !allowed.has(request.url)}));
    ses.setPermissionCheckHandler(() => false);
    ses.setPermissionRequestHandler((_contents, _permission, respond) => respond(false));
    ses.setDevicePermissionHandler(() => false);
    ses.setDisplayMediaRequestHandler((_request, respond) => respond({}));
    ses.on("will-download", e => e.preventDefault());
}

function windowPreferences(preload, ses) {
    return {
        session: ses, preload, sandbox: true, contextIsolation: true, nodeIntegration: false,
        nodeIntegrationInWorker: false, nodeIntegrationInSubFrames: false, webviewTag: false,
        webSecurity: true, allowRunningInsecureContent: false, devTools: false, spellcheck: false,
        plugins: false, disableDialogs: true, navigateOnDragDrop: false,
    };
}

function readInput(role, command, data) {
    if (typeof command !== "string" || !Object.hasOwn(inputs[role], command)) throw "WINDOW_SCOPE";
    if (typeof data !== "string" || Buffer.byteLength(data) > 65536) throw "RESOURCE_LIMIT";
    let input;
    try { input = JSON.parse(data); } catch { throw "INVALID_INPUT"; }
    if (!input || typeof input !== "object" || Array.isArray(input) ||
        Object.keys(input).some(key => !inputs[role][command].includes(key))) throw "INVALID_INPUT";
    if (command === "set_appearance" && !["light", "dark", "system"].includes(input.theme)) throw "INVALID_INPUT";
    return input;
}

async function startVault({dist, preload, hostExecutable, hostEnv = process.env}) {
    await app.whenReady();
    if (process.platform === "win32") app.setAccessibilitySupportEnabled(true);
    Menu.setApplicationMenu(null);
    const ses = session.defaultSession;
    installResources(ses, dist);
    const windows = new Map();
    const identities = new Map();
    let stopping = false;
    let clearing = Promise.resolve();
    const host = launchHost(hostExecutable, hostEnv, () => {
        stopping = true;
        app.exit(1);
    });
    app.once("before-quit", () => {stopping = true; host.stop();});

    function open(role) {
        const previous = windows.get(role);
        if (previous && !previous.isDestroyed()) { previous.focus(); return previous; }
        const win = new BrowserWindow({
            width: 1050, height: 770, minWidth: 680, minHeight: 560, show: false, autoHideMenuBar: true,
            title: role === "main" ? "Aevotum Vault" : "Aevotum Vault · Signing and recovery",
            webPreferences: windowPreferences(preload, ses),
        });
        const contents = win.webContents;
        windows.set(role, win);
        identities.set(contents, role);
        win.once("ready-to-show", () => win.show());
        win.once("close", () => identities.delete(contents));
        win.once("closed", () => {
            windows.delete(role);
            identities.delete(contents);
            if (stopping) return;
            if (role === "main") {app.quit(); return;}
            // A blocking native approval belongs to the window that presented it.
            // If that window disappears mid-operation, end this entire host session.
            if (host.current?.scope === "custody" && host.current.command !== "set_appearance") {
                host.fail("WINDOW_SCOPE");
                return;
            }
            clearing = host.request("custody", "custody_clear", {}).catch(() => host.fail("HOST_UNAVAILABLE"));
        });
        contents.once("render-process-gone", () => {
            if (!stopping && !win.isDestroyed()) win.destroy();
        });
        win.loadURL(pages[role]).catch(() => host.fail("HOST_UNAVAILABLE"));
        return win;
    }

    ipcMain.handle("vault:command", async (event, cmd, data) => {
        try {
            const owner = event.sender;
            const frame = event.senderFrame;
            const role = identities.get(owner);
            function valid() {
                if (stopping || !role || !frame || owner.isDestroyed() || identities.get(owner) !== role) return false;
                try {
                    const url = frame.url;
                    return frame === owner.mainFrame && frame.parent === null && owner.getURL() === url &&
                        (url === pages[role] || (role === "main" && url === pages.main + "#workspace"));
                } catch {return false;}
            }
            if (!valid()) throw "WINDOW_SCOPE";
            const input = readInput(role, cmd, data);
            const value = await host.request(role, cmd, input, valid);
            if (!valid()) throw "WINDOW_SCOPE";
            if (cmd === "open_custody") {
                await clearing;
                if (!valid()) throw "WINDOW_SCOPE";
                open("custody");
            } else if (cmd === "set_appearance") {
                nativeTheme.themeSource = input.theme;
            }
            return {ok: true, value};
        } catch (reason) {
            return {ok: false, error: typeof reason === "string" && /^[A-Z0-9_]{1,64}$/.test(reason) ? reason : "HOST_FAILURE"};
        }
    });
    return {
        main: open("main"), windowFor: role => windows.get(role),
        finishHost: () => {stopping = true; return host.finish();},
    };
}

module.exports = {configureVaultRuntime, startVault, windowPreferences};
