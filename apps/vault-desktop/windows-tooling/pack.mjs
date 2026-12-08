import fs from "node:fs/promises";
import path from "node:path";
import { packager } from "@electron/packager";
import { flipFuses, getCurrentFuseWire, FuseVersion, FuseV1Options as F } from "@electron/fuses";

const [source, cache, out, icon, version, runtime] = process.argv.slice(2);
if (!runtime || !path.isAbsolute(source) || !path.isAbsolute(out)) throw Error("Expected absolute build directories");
const [folder] = await packager({
    dir: source, out, name: "Aevotum Vault", executableName: "aevotum-vault-desktop", icon,
    appBundleId: "org.aevotum.vault.desktop", appVersion: version,
    platform: "win32", arch: "x64", electronVersion: runtime, electronZipDir: cache,
    asar: true, prune: false, overwrite: false, download: {quiet: true},
    win32metadata: {CompanyName:"Aevotum", FileDescription:"Aevotum Vault", ProductName:"Aevotum Vault"},
});
const binary = path.join(folder, "aevotum-vault-desktop.exe");
const flags = {
    [F.RunAsNode]: false, [F.EnableCookieEncryption]: true,
    [F.EnableNodeOptionsEnvironmentVariable]: false, [F.EnableNodeCliInspectArguments]: false,
    [F.EnableEmbeddedAsarIntegrityValidation]: true, [F.OnlyLoadAppFromAsar]: true,
    [F.GrantFileProtocolExtraPrivileges]: false,
};
await flipFuses(binary, {version: FuseVersion.V1, ...flags});
const wire = await getCurrentFuseWire(binary);
const report = {};
for (const [k,v] of Object.entries(flags)) {
    if (wire[k] !== (v ? 49 : 48)) throw Error("Electron fuse mismatch: "+F[k]);
    report[F[k]] = v;
}
await fs.writeFile(path.join(out, "fuses.json"), JSON.stringify(report,null,2)+"\n", {flag:"wx"});
console.log(folder);
