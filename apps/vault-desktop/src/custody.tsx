import { useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { usePreferences } from "./preferences";
import type { Checkpoint } from "./review-types";

const actions = ["party_one","party_two","sponsor","register","payment_sign","recovery_sign","begin","complete","n1_payment"] as const;
type Action = typeof actions[number];
type Slot = "payment"|"agreement"|"documents"|"recovery"|"evidence"|"checkpoint"|"key"|"party_response"|"recovery_response";
type Preview = {ticket:string; summary:string; confirmation:string};
type Saved = {state:string; checkpoint:Checkpoint|null};
const labels = {
    contracts:["Agreements","电子协议","電子協議"], payments:["Payments","支付","支付"], recoveryGroup:["Recovery","恢复","恢復"], edit:["Files and checkpoint","文件与检查点","檔案與檢查點"],
    heading:["Signing and recovery","签署与恢复","簽署與恢復"], overview:["Choose an operation","选择操作","選取操作"],
    party_one:["Sign as first party","第一方签署","第一方簽署"], party_two:["Sign as second party","第二方签署","第二方簽署"],
    sponsor:["Authorize exact fee","授权固定费用","授權固定費用"], register:["Register agreement","登记电子协议","登記電子協議"],
    recovery_sign:["Sign recovery request","签署恢复请求","簽署恢復請求"], begin:["Start recovery","提交恢复","提交恢復"],
    complete:["Complete frozen recovery","完成已冻结的恢复","完成已凍結的恢復"],
    n1_payment:["Sign N1 transfer","签署 N1 转账","簽署 N1 轉帳"],
    systemUnlock:["Unlock the selected keys in the system dialog when exporting.","导出时通过系统对话框解锁所选钥包。","匯出時透過系統對話框解鎖所選鑰包。"],
    transaction_exported:["Signed transaction exported","已导出已签署交易","已匯出已簽署交易"],
    payment_sign:["Sign a payment","签署支付","簽署支付"], payment:["Select payment request","选择支付请求","選取支付請求"],
    agreement:["Select agreement request","选择协议请求","選取協議請求"], documents:["Select encrypted documents","选择加密文档","選取加密文件"],
    recovery:["Select recovery request","选择恢复请求","選取恢復請求"], evidence:["Select pending evidence","选择待恢复证据","選取待恢復證據"],
    checkpoint:["Select independent checkpoint","选择独立检查点","選取獨立檢查點"], key:["Add encrypted key","添加加密钥包","加入加密鑰包"],
    party_response:["Add agreement response","添加协议签署文件","加入協議簽署檔"], recovery_response:["Add recovery response","添加恢复签署文件","加入恢復簽署檔"],
    docPass:["Document password","文档密码","文件密碼"], keyPass:["Key password","钥包密码","鑰包密碼"],
    height:["Local completion height","本地完成高度","本機完成高度"], subject:["Subject if several are pending","多个待恢复主体时指定主体","多個待恢復主體時指定主體"],
    review:["Review operation","核对操作","核對操作"], clear:["Clear session","清空会话","清空工作階段"],
    files:["Selected files","已选文件","已選檔案"], confirm:["Confirmation","确认词","確認詞"],
    consent:["Type the displayed word to approve these exact details.","逐项核对后输入所示确认词。","逐項核對後輸入所示確認詞。"],
    save:["Approve and save","确认并保存","確認並儲存"], saveCP:["Save new checkpoint","保存新检查点","儲存新檢查點"],
    ready:["Ready for confirmation","等待确认","等待確認"], signature:["Signature saved","签署文件已保存","簽署檔已儲存"],
    agreement_confirmed:["Agreement registered","协议已登记","協議已登記"], recovery_pending:["Recovery pending","恢复目标已冻结","恢復目標已凍結"],
    recovery_complete:["Recovery completed","已完成恢复","已完成恢復"], checkpointSaved:["Checkpoint saved","检查点已保存","檢查點已儲存"],
    stage:["Working locally…","正在本地处理…","正在本機處理…"], hint:["The signer unlocks the selected key for one approved operation. A signature file can be exchanged offline.",
        "所选钥包只为本次确认的操作解锁。签署文件可离线交给另一方。","所選鑰包只為本次確認的操作解鎖。簽署檔可離線交給另一方。"],
    idle:["Session ready","会话已就绪","工作階段已就緒"], failed:["Operation stopped","操作已停止","操作已停止"],
} as const;
type Label=keyof typeof labels;
const call=<T,>(name:string,input?:object)=>invoke<T>(name,input===undefined?{}:{input});
export function Custody(){
    const {lang}=usePreferences();const index=lang==="en"?0:lang==="zh-Hans"?1:2;
    const t=(k:Label)=>labels[k][index];
    const [mode,setMode]=useState<Action>("party_one"), [files,setFiles]=useState<Partial<Record<Slot,string[]>>>({});
    const [preview,setPreview]=useState<Preview|null>(null),[saved,setSaved]=useState<Saved|null>(null),[notice,setNotice]=useState<string>("");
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
        if(flight.current)return;flight.current=true;setBusy(true);setNotice("");
        try{await fn();}catch(e){wipe();invalidate();setNotice(t("failed")+" · "+String(e));}
        finally{flight.current=false;setBusy(false);}
    }
    const reset=(next:Action)=>task(async()=>{await call("custody_clear");wipe();invalidate();setFiles({});setHeight("");setSubject("");setMode(next);setNotice(t("idle"));});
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
        invalidate();setSaved(result);setNotice(t(result.state as Label));
    });
    return <main className="custody wrap"><header><span>Aevotum Vault</span><h1>{t("heading")}</h1><p>{t("hint")}</p></header>
        <div className="custody-layout"><fieldset disabled={busy} className="custody-rail"><legend>{t("overview")}</legend>
        {([[t("payments"),["n1_payment","payment_sign"]],[t("contracts"),["party_one","party_two","sponsor","register"]],[t("recoveryGroup"),["recovery_sign","begin","complete"]]] as const).map(([group,modes])=><div key={group}><h2>{group}</h2><div className="custody-actions">{modes.map(a=><button type="button" aria-current={a===mode?"step":undefined} aria-controls="custody-operation" key={a} onClick={()=>reset(a)}>{t(a)}</button>)}</div></div>)}</fieldset>
        <div className="custody-body"><fieldset id="custody-operation" disabled={busy}><legend>{t(mode)}</legend>
        <details open={!preview}><summary>{t("edit")}</summary><div className="custody-files">{slots.map(slot=><div key={slot}><button type="button" onClick={()=>choose(slot)}>{t(slot)}</button>
        {(files[slot]??[]).map((n,i)=><span key={i}>{n}</span>)}</div>)}</div>
        {mode==="complete"&&<><label>{t("height")}<input aria-label={t("height")} inputMode="numeric" maxLength={20} value={height} onChange={e=>{invalidate();setHeight(e.target.value)}}/></label>
        <label>{t("subject")}<input aria-label={t("subject")} maxLength={96} value={subject} onChange={e=>{invalidate();setSubject(e.target.value)}}/></label></>}
        {n1&&<p className="wallet-hint">{t("systemUnlock")}</p>}
        {agreement&&signing&&<label>{t("docPass")}<input ref={password} aria-label={t("docPass")} type="password" autoComplete="off" maxLength={1024}/></label>}
        </details><div className="actions"><button type="button" className="primary" onClick={inspect}>{t("review")}</button><button type="button" onClick={()=>reset(mode)}>{t("clear")}</button></div></fieldset>
        <output role="status" hidden={!busy&&!notice}>{busy?t("stage"):notice}</output>
        {preview&&<fieldset disabled={busy}><legend>{t("ready")}</legend><pre tabIndex={0} aria-label={t("review")}>{preview.summary}</pre><p>{t("consent")} <strong>{preview.confirmation}</strong></p>
        <label>{t("confirm")}<input aria-label={t("confirm")} value={answer} maxLength={10} autoComplete="off" onChange={e=>setAnswer(e.target.value)}/></label>
        {signing&&(files.key??[]).map((_,i)=><label key={i}>{t("keyPass")} {i+1}<input ref={n=>{keys.current[i]=n;}} aria-label={t("keyPass")+" "+(i+1)} type="password" autoComplete="off" maxLength={1024}/></label>)}
        <button type="button" className="primary" disabled={answer!==preview.confirmation} onClick={execute}>{t("save")}</button></fieldset>}
        {saved?.checkpoint&&<section><pre>{JSON.stringify(saved.checkpoint,null,2)}</pre><button type="button" disabled={busy} onClick={()=>task(async()=>{await call("custody_checkpoint",{language:lang});setNotice(t("checkpointSaved"));})}>{t("saveCP")}</button></section>}
    </div></div></main>;
}
