import { useEffect, useRef, useState } from "react";
import { invoke } from "./bridge";
import { catalogs } from "./locales";
import { custodyError } from "./custody-errors";
import { renderReview, type ReviewLines } from "./review-copy";
import { PreferenceControls } from "./preference-controls";
import { usePreferences } from "./preferences";
import type { Checkpoint } from "./review-types";

const actions = ["party_one","party_two","sponsor","register","payment_sign","recovery_sign","begin","complete","n1_payment"] as const;
type Action = typeof actions[number];
type Slot = "payment"|"agreement"|"documents"|"recovery"|"evidence"|"checkpoint"|"key"|"party_response"|"recovery_response";
type Preview = {ticket:string; summary:string; lines?:ReviewLines; confirmation:string};
type Saved = {state:string; checkpoint:Checkpoint|null};
type Label=keyof (typeof catalogs)["en"]["custody"];
const call=<T,>(name:string,input?:object)=>invoke<T>(name,input===undefined?{}:{input});
export function Custody(){
    const settings = usePreferences();
    const {lang} = settings;
    const t=(k:Label)=>catalogs[lang].custody[k];
    useEffect(() => {document.title="Aevotum Vault · "+catalogs[lang].custody.heading;},[lang]);
    const [mode,setMode]=useState<Action>("party_one"), [files,setFiles]=useState<Partial<Record<Slot,string[]>>>({});
    const [preview,setPreview]=useState<Preview|null>(null),[saved,setSaved]=useState<Saved|null>(null),[notice,setNotice]=useState<Label|null>(null),[error,setError]=useState("");
    const [busy,setBusy]=useState(false),[height,setHeight]=useState(""),[subject,setSubject]=useState(""),[answer,setAnswer]=useState("");
    const password=useRef<HTMLInputElement>(null), keys=useRef<Array<HTMLInputElement|null>>([]), flight=useRef(false);
    const agreement=mode==="party_one"||mode==="party_two"||mode==="sponsor"||mode==="register";
    const signing=agreement?mode!=="register":(mode==="recovery_sign"||mode==="payment_sign");
    const n1=mode==="n1_payment";
    const slots:Slot[]=n1?["key"]:[agreement?"agreement":mode==="complete"?"evidence":mode==="payment_sign"?"payment":"recovery","checkpoint"];
    if(agreement&&signing)slots.push("documents");
    if(signing)slots.push("key");
    if(mode==="register")slots.push("party_response");
    if(mode==="begin")slots.push("recovery_response");
    const wipe=()=>{if(password.current)password.current.value="";for(const input of keys.current)if(input)input.value="";};
    const invalidate=()=>{setPreview(null);setSaved(null);setAnswer("");};
    async function task(fn:()=>Promise<void>){
        if(flight.current)return;flight.current=true;setBusy(true);setNotice(null);setError("");
        try{await fn();}catch(e){wipe();invalidate();setError(String(e));}
        finally{flight.current=false;setBusy(false);}
    }
    const reset=(next:Action)=>task(async()=>{await call("custody_clear");wipe();invalidate();setFiles({});setHeight("");setSubject("");setMode(next);setNotice("idle");});
    const choose=(slot:Slot)=>task(async()=>{
        wipe();invalidate();const multi=["key","party_response","recovery_response"].includes(slot);
        if(!multi)setFiles(f=>({...f,[slot]:[]}));
        const name=await call<string>("custody_select",{slot:n1&&slot==="key"?"n1_key":slot,language:lang});
        setFiles(f=>({...f,[slot]:multi?[...(f[slot]??[]),name]:[name]}));
    });
    const inspect=()=>task(async()=>{
        invalidate();const secret=password.current?.value??"";if(password.current)password.current.value="";
        const p=await call<Preview>("custody_review",{action:mode,password:secret,height,subject});setPreview(p);
    });
    const execute=()=>task(async()=>{
        if(!preview)return;const passwords=signing?(files.key??[]).map((_,i)=>keys.current[i]?.value??""):[];
        wipe();const result=await call<Saved>("custody_execute",{ticket:preview.ticket,answer,passwords,language:lang});
        invalidate();setSaved(result);setNotice(result.state as Label);
    });
    return <main className="custody wrap"><header><div><span>Aevotum Vault</span><h1>{t("heading")}</h1></div><PreferenceControls settings={settings} className="custody-preferences" /></header>
        <div className="custody-layout"><fieldset disabled={busy} className="custody-rail"><legend>{t("overview")}</legend>
        {([[t("payments"),["n1_payment","payment_sign"]],[t("contracts"),["party_one","party_two","sponsor","register"]],[t("recoveryGroup"),["recovery_sign","begin","complete"]]] as const).map(([group,modes])=><div key={group}><h2>{group}</h2><div className="custody-actions">{modes.map(a=><button type="button" aria-current={a===mode?"step":undefined} aria-controls="custody-operation" key={a} onClick={()=>reset(a)}>{t(a)}</button>)}</div></div>)}</fieldset>
        <div className="custody-body"><fieldset id="custody-operation" disabled={busy}><legend>{t(mode)}</legend>
        <details open={!preview}><summary>{t("edit")}</summary><div className="custody-files">{slots.map(slot=><div key={slot}><button type="button" onClick={()=>choose(slot)}>{t(slot)}</button>
        {(files[slot]??[]).map((n,i)=><span key={i}>{n}</span>)}</div>)}</div>
        {mode==="complete"&&<><label>{t("height")}<input aria-label={t("height")} inputMode="numeric" maxLength={20} value={height} onChange={e=>{invalidate();setHeight(e.target.value)}}/></label>
        <label>{t("subject")}<input aria-label={t("subject")} dir="ltr" maxLength={96} value={subject} onChange={e=>{invalidate();setSubject(e.target.value)}}/></label></>}
        {n1&&<p className="wallet-hint">{t("systemUnlock")}</p>}
        {agreement&&signing&&<label>{t("docPass")}<input ref={password} aria-label={t("docPass")} type="password" autoComplete="off" maxLength={1024}/></label>}
        </details><div className="actions"><button type="button" className="primary" onClick={inspect}>{t("review")}</button><button type="button" onClick={()=>reset(mode)}>{t("clear")}</button></div></fieldset>
        <output role="status" hidden={!busy&&!notice&&!error}>{busy?t("stage"):error?custodyError(lang,error):notice?t(notice):""}</output>
        {preview&&<fieldset disabled={busy}><legend>{t("ready")}</legend><pre tabIndex={0} aria-label={t("review")}>{renderReview(preview.lines,preview.summary,lang)}</pre><p>{t("consent")} <strong dir="ltr">{preview.confirmation}</strong></p>
        <label>{t("confirm")}<input aria-label={t("confirm")} dir="ltr" value={answer} maxLength={10} autoComplete="off" onChange={e=>setAnswer(e.target.value)}/></label>
        {signing&&(files.key??[]).map((_,i)=><label key={i}>{t("keyPass")} {i+1}<input ref={n=>{keys.current[i]=n;}} aria-label={t("keyPass")+" "+(i+1)} type="password" autoComplete="off" maxLength={1024}/></label>)}
        <button type="button" className="primary" disabled={answer!==preview.confirmation} onClick={execute}>{t("save")}</button></fieldset>}
        {saved?.checkpoint&&<section><pre dir="ltr">{JSON.stringify(saved.checkpoint,null,2)}</pre><button type="button" disabled={busy} onClick={()=>task(async()=>{await call("custody_checkpoint",{language:lang});setNotice("checkpointSaved");})}>{t("saveCP")}</button></section>}
    </div></div></main>;
}
