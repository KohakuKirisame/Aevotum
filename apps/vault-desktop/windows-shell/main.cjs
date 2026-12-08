"use strict";

const {app} = require("electron");
const fs = require("node:fs");
const path = require("node:path");
const {createHash} = require("node:crypto");
const {configureVaultRuntime, startVault} = require("./vault-window.cjs");

if (!app.isPackaged || path.basename(app.getAppPath()) !== "app.asar" || process.argv.length !== 1 || process.platform !== "win32") {
    app.exit(2);
} else {
    const local = process.env.LOCALAPPDATA;
    if (!local || !/^[a-z]:[\\/]/i.test(local)) throw Error("Local application data directory is unavailable");
    const profile = path.join(local, "org.aevotum.vault.desktop", "chromium-profile");
    fs.mkdirSync(profile, {recursive: true});
    app.setPath("userData", profile);
    app.setPath("sessionData", profile);
    configureVaultRuntime();
    app.setAppUserModelId("org.aevotum.vault.desktop");
    const hostExecutable = path.join(process.resourcesPath, "native", "aevotum-vault-windows-service.exe");
    async function launch() {
        const expected = require("./service-integrity.json");
        const stat = await fs.promises.lstat(hostExecutable);
        if (!stat.isFile() || stat.size !== expected.bytes || stat.size > 64 * 1024 * 1024)
            throw Error("Invalid native service image");
        const hash = createHash("sha256");
        for await (const chunk of fs.createReadStream(hostExecutable)) hash.update(chunk);
        if (hash.digest("hex") !== expected.sha256) throw Error("Native service integrity check failed");
        await startVault({dist: path.join(__dirname, "dist"), preload: path.join(__dirname, "preload.cjs"), hostExecutable});
    }
    launch().catch(() => app.exit(1));
}
