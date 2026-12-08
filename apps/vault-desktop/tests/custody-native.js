async function exercise(steps, capture) {
    const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
    async function wait(fn) {
        for (let i=0;i<320;i++) { const value=fn(); if(value) return value; await delay(50); }
        throw new Error("Timed out: " + document.querySelector("output")?.textContent);
    }
    let step = "startup", masked = 0, captured=false;
    try {
        await wait(()=>document.querySelector(".custody"));
        for (const [action,value] of steps) {
            step = action + " " + value;
            const button=()=>Array.from(document.querySelectorAll("button")).find(b=>b.textContent===value);
            if(action==="click"){const b=await wait(()=>{const e=button();return e && !e.disabled && !e.closest("fieldset:disabled") && e;});b.click();}
            else if(action==="expect"){await wait(()=>Array.from(document.querySelectorAll("span,button,output,legend")).some(e=>e.textContent===value));}
            else if(action==="disabled"){await wait(()=>button()?.disabled);}
            else if(["type","secret","wrong_secret"].includes(action)){
                const [label, raw]=value.split("|");
                const input=await wait(()=>Array.from(document.querySelectorAll("input")).find(e=>e.getAttribute("aria-label")===label));
                if(action!=="type"){if(input.type!=="password")throw Error("unmasked credential");masked++;}
                const content=action==="secret"?"public-synthetic-demo-passphrase":action==="wrong_secret"?"wrong-synthetic-password":raw;
                Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value").set.call(input,content);
                input.dispatchEvent(new Event("input",{bubbles:true}));
            } else throw Error("Unexpected test action");
            if(capture && !captured && action==="expect" && value==="Ready for confirmation"){
                captured=true;
                for(const [lang,theme] of [["en","light"],["en","dark"],["zh-Hans","light"],["zh-Hans","dark"]]){
                    for(const [k,v] of [["language",lang],["theme",theme]]){
                        localStorage.setItem("vault."+k,v);window.dispatchEvent(new StorageEvent("storage",{key:"vault."+k,newValue:v}));
                    }
                    await wait(()=>document.documentElement.lang===lang && document.documentElement.dataset.theme===theme);
                    await delay(80);
                    if(Array.from(document.querySelectorAll('input[type=password]')).some(e=>e.value))throw Error("credential present during capture");
                    window.custodyShotReady=false;document.title="M3.capture-"+lang+"-"+theme;
                    await wait(()=>window.custodyShotReady);
                }
                for(const [k,v] of [["language","en"],["theme","system"]]){
                    localStorage.setItem("vault."+k,v);window.dispatchEvent(new StorageEvent("storage",{key:"vault."+k,newValue:v}));
                }
                await wait(()=>document.documentElement.lang==="en");
            }
            await delay(30);
        }
        let denied=false;
        try {
            const input={id:"0",checkpoint:{trusted_genesis:"",expected_endpoint:""}};
            if(window.vaultDesktop) await window.vaultDesktop.invoke("review_input",input);
            else await window.__TAURI_INTERNALS__.invoke("review_input",{input});
        } catch(e){denied=window.vaultDesktop ? String(e)==="WINDOW_SCOPE" : /not allowed|denied/i.test(String(e));}
        if(!denied)throw Error("Read-only command accessible in custody window");
        window.custodyResult={passed:true,steps:steps.length,maskedInputs:masked,readonlyCommandDenied:denied};
    } catch(e) {window.custodyResult={passed:false,step,error:String(e)};}
    document.title="M3.result";
}
