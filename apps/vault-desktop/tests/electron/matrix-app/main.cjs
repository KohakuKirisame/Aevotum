"use strict";

// Test-only Electron main. It loads the shipping UI and broker while the separate
// Rust probe selects synthetic files from the same plan used by the native tests.
const {app, BrowserWindow, session} = require("electron");
const fs = require("node:fs");
const {createHash}=require("node:crypto");
const path = require("node:path");
const {configureVaultRuntime,startVault,windowPreferences}=require("../../../windows-shell/vault-window.cjs");
const [executable, dir, phase, captureArg] = process.argv.slice(2);
const capture = captureArg === "--capture";
const tests = path.resolve(__dirname,"../..");
const desktop = path.dirname(tests);
const preload = path.join(desktop,"windows-shell/preload.cjs");
const source = name => fs.readFileSync(path.join(tests,name),"utf8");
const profile = path.join(dir,"electron-profile");
fs.mkdirSync(profile,{recursive:true});
app.setPath("userData",profile);
configureVaultRuntime();

async function captureWallet(win, name) {
    win.setContentSize(1050,770);
    const data = await win.webContents.executeJavaScript(`(async()=>{
        await document.fonts.ready;
        window.scrollTo(0,0);
        await new Promise(resolve=>setTimeout(resolve,80));
        const get=selector=>document.querySelector(selector);
        const address=get(".account-details .full-address");
        const digest=Array.from(document.querySelectorAll(".account-details .review-fields dd bdi")).find(e=>/^[0-9a-f]{96}$/.test(e.textContent));
        const nav=Array.from(document.querySelectorAll(".vault-navigation button"),b=>[b.textContent.trim(),b.getBoundingClientRect().top,b.getBoundingClientRect().bottom]);
        return {width:innerWidth,height:innerHeight,language:document.documentElement.lang,direction:document.documentElement.dir,
            theme:document.documentElement.dataset.theme,amount:get(".portfolio-amount").firstChild.textContent.trim(),
            state:get(".proven-account span").textContent,header:get(".network-reference span").textContent,
            address:address.textContent.trim(),addressDirection:getComputedStyle(address).direction,digest:digest?.textContent,
            digestDirection:digest && getComputedStyle(digest).direction,nav,
            oldChinese:/还需要独立证据|還需要獨立證據/.test(get(".account-details").innerText)};
    })()`);
    if (data.width!==1050 || data.height!==770 || data.oldChinese || data.nav.length!==3 ||
        data.nav.some(([,top,bottom])=>top<0 || bottom>data.height) || !/^[0-9a-f]{96}$/.test(data.address) ||
        data.addressDirection!=="ltr" || !data.digest || data.digestDirection!=="ltr" ||
        data.amount!==new Intl.NumberFormat(data.language).format(1000)) throw Error("Wallet capture mismatch: "+JSON.stringify(data));
    const image=await win.webContents.capturePage();
    const png=image.toPNG();
    fs.writeFileSync(path.join(dir,name+".png"),png);
    fs.writeFileSync(path.join(dir,name+".json"),JSON.stringify({...data,png:image.getSize(),sha256:createHash("sha256").update(png).digest("hex")},null,2)+"\n");
}

function monitor(win, script, resultName, state) {
    const contents = win.webContents;
    return new Promise((resolve,reject)=>{
        let reloading = false;
        const inject = () => {
            reloading = false;
            contents.executeJavaScript('(async()=>{if(window.__matrixRunning)return;window.__matrixRunning=true;return '+
                script+'})()').catch(e=>{if(!reloading) reject(e);});
        };
        contents.on("did-finish-load",inject);
        contents.on("page-title-updated",(_event,title)=>{
            (async()=>{
                if (title === "G14.reload" && resultName==="main.json") {
                    reloading = true;
                    contents.reload();
                    return;
                }
                const mainCapture = /^capture:((?:wallet|transfer|evidence|history|request)-(?:en|zh|hant|ar|de|uk)-(?:light|dark))$/.exec(title);
                const custodyCapture = /^M3\.capture-((?:en|zh-Hans|zh-Hant)-(?:light|dark))$/.exec(title);
                if(capture && (mainCapture || custodyCapture)) {
                    const html = await contents.executeJavaScript(source("snapshot.js"));
                    if(typeof html!=="string" || html.length>1000000 || html.includes("public-synthetic-demo-passphrase"))
                        throw Error("Invalid synthetic snapshot");
                    const name=(mainCapture||custodyCapture)[1];
                    fs.writeFileSync(path.join(dir,name+".html"),html);
                    if (name.startsWith("wallet-")) await captureWallet(win,name);
                    await contents.executeJavaScript(mainCapture ? "window.captureSaved=true" : "window.custodyShotReady=true");
                    return;
                }
                if(title !== (state==="custodyResult" ? "M3.result" : "G14.done")) return;
                const record = await contents.executeJavaScript("window."+state);
                if(!record || typeof record.passed!=="boolean") throw Error("Missing renderer matrix result");
                record.runtime = {electron:process.versions.electron,chromium:process.versions.chrome,renderer_pid:contents.getOSProcessId()};
                fs.writeFileSync(path.join(dir,resultName),JSON.stringify(record,null,2)+"\n");
                if(!record.passed) throw Error(resultName+": "+JSON.stringify(record));
                resolve();
            })().catch(reject);
        });
        if(!contents.isLoadingMainFrame() && contents.getURL().startsWith("app://vault/")) inject();
    });
}

async function run() {
    const controller = await startVault({
        dist:path.join(desktop,"dist"),preload,hostExecutable:executable,
        hostEnv:{...process.env,AEVOTUM_DESKTOP_MATRIX_DIR:dir,AEVOTUM_DESKTOP_MATRIX_MODE:phase},
    });
    fs.writeFileSync(path.join(dir,"webview-version.txt"),"Electron "+process.versions.electron+" / Chromium "+process.versions.chrome+"\n");
    if (phase==="custody") {
        const plan = JSON.parse(fs.readFileSync(path.join(dir,"plan.json")));
        const actions = plan.filter(([cmd,text])=>!["open","save","cancel"].includes(cmd) && !(cmd==="click" && text==="Signing and recovery"));
        const main = controller.main.webContents;
        if(main.isLoadingMainFrame() || main.getURL()!=="app://vault/index.html") {
            await new Promise(resolve=>main.once("did-finish-load",resolve));
        }
        await main.executeJavaScript('window.vaultDesktop.invoke("open_custody",{})');
        await monitor(controller.windowFor("custody"), '('+source("custody-native.js")+')('+JSON.stringify(actions)+','+capture+')',
            "webview.json","custodyResult");
        await controller.finishHost();
        return;
    }
    const spec = JSON.parse(fs.readFileSync(path.join(dir,"smoke.json")));
    const test = source("native.js"), views = source("views.js");
    const trusted = '('+test+')('+JSON.stringify(spec.context)+',false,'+JSON.stringify(spec.matrix)+','+views+','+capture+','+(phase==="reopen")+')';
    const jobs=[monitor(controller.main,trusted,phase==="reopen"?"book-restart.json":"main.json","nativeG14Record")];
    if (phase==="main") {
        const other = new BrowserWindow({width:220,height:120,show:false,webPreferences:windowPreferences(preload,session.defaultSession)});
        jobs.push(monitor(other,'('+test+')({},true)',"unprivileged.json","nativeG14Record"));
        await other.loadURL("app://vault/index.html");
    }
    await Promise.all(jobs);
    await controller.finishHost();
}
run().then(()=>app.quit()).catch(e=>{console.error(String(e)); app.once("before-quit",()=>app.exit(1)); app.quit();});
