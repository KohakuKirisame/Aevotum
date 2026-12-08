"""Installed application acceptance for separate members, fee consent and local recovery."""
from pathlib import Path
import json
import subprocess

def plan(fixture, out, step):
    inputs=fixture/"m3/inputs"
    folders={}
    def dest(label,filename):
        path=out/label;path.mkdir();folders[label]=path/filename;return folders[label]
    def pick(label,path):
        step("click",label);step("open",path);step("expect",path.name)
    def field(name,value):step("type",name+"|"+value)
    def choose_action(name):step("click",name);step("expect","Session ready")
    def review():step("click","Review operation");step("expect","Ready for confirmation")
    def approve(verb,path,expected,key_count=0):
        step("disabled","Approve and save");field("Confirmation",verb)
        for i in range(key_count):step("secret","Key password "+str(i+1))
        step("click","Approve and save");step("save",path);step("expect",expected)
    step("click","Signing and recovery");step("expect","Sign as first party")
    for action,role,keys in (("Sign as first party","party-a",["party-a-0","party-a-1"]),
                             ("Sign as second party","party-b",["party-b-0"]),("Authorize exact fee","sponsor",["sponsor-0"])):
        choose_action(action)
        pick("Select agreement request",inputs/"round-1.agreq");pick("Select independent checkpoint",inputs/"agreement-checkpoint.json")
        pick("Select encrypted documents",inputs/"round-1.agdoc")
        for key in keys:pick("Add encrypted key",inputs/(key+".avkey"))
        if role=="party-a":
            step("wrong_secret","Document password");step("click","Review operation");step("expect","Check the password. · UNLOCK_FAILED")
        step("secret","Document password");review()
        approve("SIGN",dest(role,"agreement-member.agsig"),"Signature saved",len(keys))
    choose_action("Register agreement");pick("Select agreement request",inputs/"round-1.agreq");pick("Select independent checkpoint",inputs/"agreement-checkpoint.json")
    pick("Add agreement response",folders["party-a"]);step("click","Review operation");step("expect","Required authorization was missing · POLICY_UNSATISFIED")
    for role in ["party-b","sponsor"]:pick("Add agreement response",folders[role])
    review();approve("REGISTER",dest("agreement","confirmed.agledger"),"Agreement registered")
    step("click","Save new checkpoint");step("save",dest("agreement-pin","checkpoint.json"));step("expect","Checkpoint saved")
    choose_action("Sign a payment");pick("Select payment request",inputs/"payment.avreq");pick("Select independent checkpoint",inputs/"n0-checkpoint.json")
    pick("Add encrypted key",inputs/"spend-0.avkey");review()
    field("Confirmation","SIGN");step("secret","Key password 1");step("click","Approve and save");step("cancel");step("expect","File selection cancelled.")
    review();approve("SIGN",dest("native-payment","payment-member.avsig"),"Signature saved",1)
    choose_action("Sign recovery request");pick("Select recovery request",inputs/"recovery.avreq");pick("Select independent checkpoint",inputs/"n0-checkpoint.json")
    for key in ["cold-a-0","cold-a-1"]:pick("Add encrypted key",inputs/(key+".avkey"))
    review();approve("SIGN",dest("cold-a","recovery-member.avsig"),"Signature saved",2)
    choose_action("Start recovery");pick("Select recovery request",inputs/"recovery.avreq");pick("Select independent checkpoint",inputs/"n0-checkpoint.json")
    pick("Add recovery response",folders["cold-a"]);pick("Add recovery response",inputs/"cold-b.avsig")
    review();approve("BEGIN",dest("pending","pending.evidence"),"Recovery pending")
    step("click","Save new checkpoint");step("save",dest("pending-pin","checkpoint.json"));step("expect","Checkpoint saved")
    choose_action("Complete frozen recovery");pick("Select pending evidence",folders["pending"]);pick("Select independent checkpoint",folders["pending-pin"])
    field("Local completion height","29");step("click","Review operation");step("expect","Waiting period had not elapsed · RECOVERY_TOO_EARLY")
    field("Local completion height","30");review();approve("COMPLETE",dest("complete","recovered.evidence"),"Recovery completed")
    step("click","Save new checkpoint");step("save",dest("complete-pin","checkpoint.json"));step("expect","Checkpoint saved")
    return folders

def verify(paths, fixture, cli):
    inputs=fixture/"m3/inputs"
    subjects=json.loads((inputs/"subjects.json").read_bytes())
    demo=cli.parent/"examples"/("agreement_demo"+cli.suffix)
    def ctx(name):
        pin=json.loads(paths[name].read_bytes());return [pin["trusted_genesis"],pin["expected_endpoint"]]
    history=subprocess.check_output([cli,"agreement","history",paths["agreement"],*ctx("agreement-pin")],text=True).splitlines()
    assert len(history)==2 and history[1].split()[1:]==["1","10"]
    base=json.loads((inputs/"n0-checkpoint.json").read_bytes())
    # The Vault assembler checks signature, balance, epoch and spend nonce on the verified N0 reducer.
    subprocess.run([cli,"vault","assemble",inputs/"payment.avreq",base["trusted_genesis"],base["expected_endpoint"],paths["native-payment"].with_suffix(".witnesses"),paths["native-payment"]],check=True)
    states={}
    for name,pin in (("pending","pending-pin"),("complete","complete-pin")):
        states[name]=json.loads(subprocess.check_output([demo,"recovery-state",paths[name],*ctx(pin),subjects["a"]]))
    assert states["pending"]["epoch"]=="0" and states["pending"]["pending"]["ready"]=="30" and states["pending"]["reserved_fee"]=="3"
    assert states["complete"]["epoch"]=="1" and states["complete"]["height"]=="30" and states["complete"]["pending"] is None
    assert states["complete"]["payment"]==states["pending"]["pending"]["next_payment"] and states["complete"]["reserved_fee"]=="0"
    assert states["complete"]["recovery_seq"]==states["pending"]["recovery_seq"]=="1"
    return {"native_payment_signed_and_checked":True,"cancelled_export_requires_new_review":True,"agreement_members_signed":2,"separate_fee_signature":True,"confirmed_record":history[1].split()[0],
            "recovery_member_signed":True,"second_recovery_member":"separate offline fixture process",
            "wrong_document_password_rejected":True,"incomplete_agreement_rejected":True,"early_completion_rejected":True,
            "pending":states["pending"],"complete":states["complete"],"real_file_dialogs":True,"masked_inputs":True}

def webview(fixture, out, cli, driver, run, capture=False):
    """Run the same React controls and Rust handlers with a scripted native-picker port."""
    import sys
    out.mkdir()
    steps=[]
    outputs=plan(fixture,out,lambda action,value="":steps.append([action,str(value)]))
    (out/"plan.json").write_text(json.dumps(steps),encoding="utf-8")
    command=[driver,out]
    if capture: command.append("--capture")
    if sys.platform=="darwin":
        command=["/usr/bin/sandbox-exec","-p",'(version 1)(allow default)(deny network-outbound (remote ip "*:*"))',*command]
    run(command,timeout=240)
    data=json.loads((out/"webview.json").read_bytes())
    if not data["passed"]:raise ValueError("Custody WebView failed: "+str(data))
    return {**data,**verify(outputs,fixture,cli),"real_file_dialogs":False,"picker":"scripted native test host"}
