async function exercise(steps) {
    const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
    async function wait(fn) {
        for (let i=0;i<320;i++) { const value=fn(); if(value) return value; await delay(50); }
        throw new Error("Timed out: " + document.querySelector("output")?.textContent);
    }
    let step = "startup", masked = 0;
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
            await delay(30);
        }
        let denied=false;
        try { await window.__TAURI_INTERNALS__.invoke("review_input",{input:{id:"0",checkpoint:{trusted_genesis:"",expected_endpoint:""}}}); }
        catch(e){denied=/not allowed|denied/i.test(String(e));}
        if(!denied)throw Error("Read-only command accessible in custody window");
        window.custodyResult={passed:true,steps:steps.length,maskedInputs:masked,readonlyCommandDenied:denied};
    } catch(e) {window.custodyResult={passed:false,step,error:String(e)};}
    document.title="M3.result";
}
