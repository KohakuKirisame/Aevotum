"use strict";

const {contextBridge, ipcRenderer} = require("electron");

// The role here selects the React view. The broker derives authority independently
// from the registered window, its live top-level frame and exact document URL.
if (process.sandboxed && process.contextIsolated && process.isMainFrame && location.protocol === "app:" && location.host === "vault" &&
    (location.pathname === "/index.html" || location.pathname === "/custody.html")) {
    contextBridge.exposeInMainWorld("vaultDesktop", {
        role: location.pathname === "/custody.html" ? "custody" : "main",
        async invoke(command, input) {
            if (typeof command !== "string" || !/^[a-z_]{1,48}$/.test(command)) throw "INVALID_COMMAND";
            if (!input || typeof input !== "object" || Array.isArray(input)) throw "INVALID_INPUT";
            let data;
            try { data = JSON.stringify(input); } catch { throw "INVALID_INPUT"; }
            if (typeof data !== "string" || data.length > 65536) throw "RESOURCE_LIMIT";
            const result = await ipcRenderer.invoke("vault:command", command, data);
            if (!result.ok) throw result.error;
            return result.value;
        },
    });
}
