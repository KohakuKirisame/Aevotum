"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const languages = ["en","zh-Hans","zh-Hant","fr","de","ru","ja","ar","es","ko","nl","da","nb","sv","fi","it","uk"];
const catalogDir = path.resolve(__dirname, "../../src/locales");
const narrow = new Set(["ar","de","fi","ru"]);

function browser(win, fn, argument = null) {
    return win.webContents.executeJavaScript("(" + fn.toString() + ")(" + JSON.stringify(argument) + ")");
}
function setLocale(win, language) {
    return browser(win, code => {
        const field = document.getElementById("language");
        field.value = code;
        field.dispatchEvent(new Event("change",{bubbles:true}));
    }, language);
}
function click(win, selector) {
    return browser(win, sel => {document.querySelector(sel).click();}, selector);
}
function text(win, selector) {
    return browser(win, sel => document.querySelector(sel)?.textContent.trim(), selector);
}
const compactSize = {width:680, height:560};
function viewport(win) {
    return browser(win, () => ({
        window:window.vaultDesktop.role, title:document.title,
        innerWidth, innerHeight, clientWidth:document.documentElement.clientWidth,
        deviceScaleFactor:devicePixelRatio, visualScale:visualViewport?.scale,
    }));
}
async function setViewport(win, compact, original, lang, wait) {
    const expected = compact ? compactSize : {width:original.innerWidth, height:original.innerHeight};
    const wc = win.webContents;
    let measured;
    try {
        if (compact) {
            // Control Blink's layout viewport directly. Native window bounds also include OS/DPI constraints.
            wc.enableDeviceEmulation({screenPosition:"desktop", viewSize:compactSize, deviceScaleFactor:1, scale:1});
        } else {
            wc.disableDeviceEmulation();
        }
        await wait(lang+" "+original.window+" viewport", async () => {
            measured = await viewport(win);
            return measured.innerWidth === expected.width && measured.innerHeight === expected.height;
        });
    } catch (error) {
        throw Error(lang+" "+original.window+" viewport: "+JSON.stringify({
            expected, actual:measured, zoomFactor:wc.getZoomFactor(), nativeContentSize:win.getContentSize(),
        }), {cause:error});
    }
}
async function inspectLayout(win, scope, language) {
    const report = await browser(win, () => {
        const width = document.documentElement.clientWidth;
        const issues = [];
        for (const button of document.querySelectorAll("button")) {
            if (!button.getClientRects().length) continue;
            const r = button.getBoundingClientRect();
            if (r.left < -1 || r.right > width+1 || button.scrollWidth > button.clientWidth+1 ||
                button.scrollHeight > button.clientHeight+1) issues.push(button.textContent.trim());
        }
        return {width, innerWidth, clientWidth:width, innerHeight, window:window.vaultDesktop.role,
            deviceScaleFactor:devicePixelRatio, visualScale:visualViewport?.scale,
            scrollWidth:document.documentElement.scrollWidth, issues};
    });
    assert.equal(report.innerWidth,compactSize.width,language+" "+scope+" layout viewport "+JSON.stringify(report));
    assert(report.width > 0 && report.width <= compactSize.width,language+" "+scope+" client width "+JSON.stringify(report));
    assert(report.scrollWidth <= report.width+1, language+" "+scope+" horizontal overflow "+JSON.stringify(report));
    assert.deepEqual(report.issues,[],language+" "+scope+" clipped controls "+JSON.stringify(report));
    return report.width;
}
async function checkLocales({main, custody, entry, output, wait, denied}) {
    const offered = await browser(main, () => Array.from(document.querySelector("#language").options,o=>o.value));
    assert.deepEqual(offered,["system",...languages]);
    const records = [];
    const originals = await Promise.all([viewport(main),viewport(custody)]);
    let compact = false;
    // Re-enter the wallet so its real address book includes the synthetic public entry saved in this process.
    await click(main,"#nav-verification");
    await wait("verification view",()=>text(main,"#view-request"));
    await click(main,"#nav-wallet");
    await wait("public address selector",()=>text(main,".book-list button"));
    for (const lang of languages) {
        const catalog = JSON.parse(fs.readFileSync(path.join(catalogDir,lang+".json"),"utf8"));
        const w=catalog.wallet, v=catalog.verify, c=catalog.custody, rtl=lang==="ar";
        if (narrow.has(lang) !== compact) {
            compact = narrow.has(lang);
            await Promise.all([main,custody].map((win,i) => setViewport(win,compact,originals[i],lang,wait)));
        }
        await setLocale(main,lang);
        for (const win of [main,custody]) {
            await wait(lang+" window language",()=>browser(win, code=>document.documentElement.lang===code,lang));
            assert.equal(await browser(win,()=>document.documentElement.dir),rtl?"rtl":"ltr",lang);
        }
        assert.equal(await text(main,"#workspace-title"),w.title);
        assert.deepEqual(await browser(main,()=>Array.from(document.querySelectorAll(".vault-navigation button"),b=>b.textContent.trim())),
            [w.wallet,w.verification,w.custody]);
        assert.equal(await text(main,".pin-button"),w.loadPin);
        assert.equal(await text(main,".wallet-panel .primary"),w.openProof);
        const row = {lang, direction:rtl?"rtl":"ltr", wallet:w.title, verification:v.title, custody:c.heading};
        if(narrow.has(lang)) row.wallet_width = await inspectLayout(main,"wallet",lang);
        if(rtl) {
            await click(main,".book-list button");
            await wait("Arabic address selection",()=>browser(main, expected=>document.getElementById("wallet-address").value===expected,entry.subject));
            await browser(main,()=>{document.querySelector(".book-content details").open=true;});
            const ids=await browser(main,()=>({
                address:getComputedStyle(document.getElementById("wallet-address")).direction,
                fields:Array.from(document.querySelectorAll(".book-content dd bdi"),n=>[n.textContent,getComputedStyle(n).direction]),
            }));
            assert.equal(ids.address,"ltr");
            assert.deepEqual(ids.fields,[[entry.network,"ltr"],[entry.chain_id,"ltr"],[entry.genesis,"ltr"]]);
            row.address_and_genesis_ltr=true;
        }
        await click(main,".wallet-tabs button:last-child");
        await wait(lang+" transfer form",()=>text(main,".transfer-panel h2"));
        assert.equal(await text(main,".transfer-panel h2"),w.transferTitle);
        assert.equal(await text(main,".transfer-panel .primary"),w.prepare);
        assert.deepEqual(await browser(main,()=>Array.from(document.querySelectorAll(".transfer-fields select"),s=>s.getAttribute("aria-label"))),
            [w.sender,w.recipient]);
        if(narrow.has(lang)) await inspectLayout(main,"transfer",lang);
        await click(main,".wallet-tabs button:first-child");
        await click(main,"#nav-verification");
        await wait(lang+" verifier",()=>text(main,"#view-request"));
        assert.equal(await text(main,"#workspace-title"),v.title);
        assert.deepEqual(await browser(main,()=>Array.from(document.querySelectorAll(".view-tabs button"),b=>b.textContent.trim())),
            [v.requestResult,v.evidenceView,v.history]);
        await click(main,"#view-request");
        assert((await text(main,".worksheet .primary")).startsWith(v.inspect),lang+" inspect request");
        await click(main,"#view-evidence");
        assert((await text(main,".worksheet .primary")).startsWith(v.verify),lang+" verify evidence");
        if(rtl) assert.deepEqual(await browser(main,()=>["genesis","endpoint"].map(id=>getComputedStyle(document.getElementById(id)).direction)),["ltr","ltr"]);
        if(narrow.has(lang)) row.verifier_width=await inspectLayout(main,"verification",lang);
        assert.equal(await text(custody,"h1"),c.heading);
        const actions=await browser(custody,()=>Array.from(document.querySelectorAll(".custody-actions button"),b=>b.textContent.trim()));
        assert.deepEqual(actions,["n1_payment","payment_sign","party_one","party_two","sponsor","register","recovery_sign","begin","complete"].map(k=>c[k]));
        for(const [operation,files] of [[c.n1_payment,[c.key]],[c.begin,[c.recovery,c.checkpoint,c.recovery_response]]]) {
            await browser(custody, label=>Array.from(document.querySelectorAll(".custody-actions button")).find(b=>b.textContent===label).click(),operation);
            await wait(lang+" native custody selection",async()=> (await text(custody,"#custody-operation legend"))===operation);
            assert.deepEqual(await browser(custody,()=>Array.from(document.querySelectorAll(".custody-files button"),b=>b.textContent.trim())),files);
            assert.equal(await text(custody,"#custody-operation .primary"),c.review);
        }
        if(narrow.has(lang)) row.custody_width=await inspectLayout(custody,"custody",lang);
        await denied(main,"wallet_verify",{language:lang,subject:entry.subject},"WALLET_PIN_REQUIRED");
        await click(main,"#nav-wallet");
        await wait(lang+" wallet return",()=>text(main,".wallet-tabs"));
        if(narrow.has(lang)) {
            const png=await main.webContents.capturePage({x:0,y:0,...compactSize});
            fs.writeFileSync(path.join(output,"wallet-"+lang+"-narrow.png"),png.toPNG());
        }
        records.push(row);
    }
    await setLocale(main,"ar");
    await wait("last choice reaches custody",()=>browser(custody,()=>document.documentElement.lang==="ar"));
    return records;
}
module.exports = {checkLocales};
