#!/usr/bin/env python3
"""Exercise the two-party agreement protocol, separate offline members and a standalone Rust verifier."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from dev import ROOT, rust_environment

def read(path):
    return json.loads(path.read_bytes())

def restrict_test_keys(folder):
    if os.name != "nt":
        return
    # Public synthetic fixture packages are given the same owner-only access as real backups.
    script = """$ErrorActionPreference='Stop'
$me=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
foreach($file in [System.IO.Directory]::EnumerateFiles($env:AEVOTUM_FIXTURE_KEYS,'*.avkey')){
 $acl=New-Object System.Security.AccessControl.FileSecurity
 $acl.SetOwner($me)
 $acl.SetAccessRuleProtection($true,$false)
 $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($me,'FullControl','Allow'))
 [System.IO.File]::SetAccessControl($file,$acl)
}"""
    subprocess.run([Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe","-NoProfile","-NonInteractive","-Command",script],
                   env={**os.environ,"AEVOTUM_FIXTURE_KEYS":str(folder)},check=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",required=True,type=Path,help="New local directory")
    args=parser.parse_args()
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    env=rust_environment() if (ROOT/".tools/rustup").is_dir() else os.environ.copy()
    cargo=shutil.which("cargo",path=env["PATH"]); start=time.monotonic();timings={}
    def run(label,cmd,**kwargs):
        now=time.monotonic()
        result=subprocess.run(cmd,cwd=kwargs.pop("cwd",ROOT),env=env,check=True,**kwargs)
        timings[label]=round(time.monotonic()-now,3)
        return result.stdout
    metadata=json.loads(run("metadata",[cargo,"metadata","--locked","--no-deps","--format-version","1"],capture_output=True))
    release=Path(metadata["target_directory"])/"release";ext=".exe" if os.name=="nt" else ""
    run("cli_build",[cargo,"build","--release","--locked","-p","aevotum-cli"])
    run("fixture_build",[cargo,"build","--release","--locked","-p","aevotum-vault","--features","agreements","--example","agreement_demo"])
    demo=release/"examples"/("agreement_demo"+ext);cli=release/("aevotum"+ext)
    folder=out/"inputs";run("prepare",[demo,"prepare",folder]);restrict_test_keys(folder)
    # Broader file permissions must fail before decryption on each native OS.
    loose=folder/"loose.avkey";shutil.copyfile(folder/"party-a-0.avkey",loose)
    if os.name=="nt":
        command="[System.IO.File]::GetAccessControl($env:AEVOTUM_FIXTURE_FILE)"
        rule=("$a="+command+"; $sid=[System.Security.Principal.SecurityIdentifier]::new('S-1-1-0'); "
              "$a.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid,'Read','Allow')); "
              "[System.IO.File]::SetAccessControl($env:AEVOTUM_FIXTURE_FILE,$a)")
        subprocess.run([Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe","-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop'; "+rule],
                       env={**env,"AEVOTUM_FIXTURE_FILE":str(loose)},check=True)
    else:loose.chmod(0o644)
    denied=subprocess.run([demo,"key-access",loose],capture_output=True)
    if not denied.returncode or b"Permissions" not in denied.stderr:raise ValueError("Loose private key access was not rejected")
    loose.unlink()
    checkpoint=read(folder/"agreement-checkpoint.json");trust=[checkpoint["trusted_genesis"],checkpoint["expected_endpoint"]]
    n0=read(folder/"n0-checkpoint.json");ns=bytes([42])*32;domain=b"AEVOTUM/AGREEMENT_KEY_SCOPE/v1";scoped=bytes.fromhex(n0["trusted_genesis"])+ns
    expected=hashlib.sha3_384(len(domain).to_bytes(8,"big")+domain+len(scoped).to_bytes(8,"big")+scoped).hexdigest()
    if run("independent_key_scope",[cli,"agreement","key-scope",n0["trusted_genesis"],ns.hex()],capture_output=True).decode().strip()!=expected:
        raise ValueError("Business key scope disagrees with independent derivation")
    produced=json.loads(run("initialize_from_offline_proofs",[cli,"agreement","initialize",folder/"opening.aggen",trust[0],folder/"base.evidence",folder/"enrolled.agledger",*sorted(folder.glob("enroll-*.agproof"))],capture_output=True))
    if (produced["trusted_genesis"],produced["expected_endpoint"])!=tuple(trust):raise ValueError("Enrollment checkpoint mismatch")
    signatures=[];tty_approvals=[]
    subjects=read(folder/"subjects.json")
    for role,keys in (("a",["party-a-0","party-a-1"]),("b",["party-b-0"]),("sponsor",["sponsor-0"])):
        path=folder/(role+".agsig")
        if os.name=="posix":
            from vault_demo import terminal_command
            # This passphrase belongs exclusively to this public synthetic demonstration.
            secret=b"public-synthetic-demo-passphrase"
            capacity="sponsor" if role=="sponsor" else "party";who=subjects["a" if role=="a" else "b"]
            tag=b"AEVOTUM/AGREEMENT_APPROVAL/v1"
            payload=bytes.fromhex(subjects["first_intent"]+who)+bytes([int(role=="sponsor")])
            approval="SIGN "+hashlib.sha3_384(len(tag).to_bytes(8,"big")+tag+len(payload).to_bytes(8,"big")+payload).hexdigest()
            prompts=[(b"Document password: ",secret,True),(f"Type {approval} to sign: ".encode(),approval.encode(),False)]
            prompts.extend((b"Key password: ",secret,True) for _ in keys)
            tty_approvals.append(terminal_command([cli,"agreement","sign",folder/"round-1.agreq",*trust,folder/"round-1.agdoc",
                                                   capacity,who,path,*[folder/(k+".avkey") for k in keys]],folder,prompts))
        else:
            run("member_"+role,[demo,"member",folder,role,path])
        signatures.append(path)
    first=folder/"confirmed.agledger"
    origin=json.loads(run("register",[cli,"agreement","register",folder/"round-1.agreq",*trust,first,*signatures],capture_output=True))
    (folder/"confirmed-checkpoint.json").write_text(json.dumps(origin,indent=2)+"\n")
    run("historical_controls",[demo,"finish",folder,first,origin["trusted_genesis"],origin["expected_endpoint"]])
    rotated=json.loads(run("rotated_from_offline_votes",[cli,"agreement","rotate",first,origin["trusted_genesis"],origin["expected_endpoint"],folder/"rotate.agrot",folder/"rotated-by-cli.agledger",*sorted(folder.glob("rotate-*.agvote"))],capture_output=True))
    if (rotated["expected_endpoint"]!=read(folder/"rotated-checkpoint.json")["expected_endpoint"] or
            (folder/"rotated-by-cli.agledger").read_bytes()!=(folder/"rotated.agledger").read_bytes()):
        raise ValueError("Fresh rotation registration differs")
    e5=read(folder/"e5.json");end=read(folder/"final-checkpoint.json")
    with tempfile.TemporaryDirectory(prefix="aevotum-agreement-consumer-") as tmp:
        consumer=Path(tmp).resolve()
        if consumer.is_relative_to(ROOT):raise ValueError("External consumer must be outside the workspace")
        (consumer/"src").mkdir()
        (consumer/"Cargo.toml").write_text('[package]\nname="agreement-recipient"\nversion="0.0.0"\nedition="2024"\n[dependencies]\n'
            +'aevotum-sdk={path='+json.dumps((ROOT/"crates/sdk").as_posix())+',default-features=false,features=["agreements"]}\n')
        shutil.copyfile(ROOT/"crates/sdk/examples/agreement_verify.rs",consumer/"src/main.rs")
        run("external_lock",[cargo,"generate-lockfile","--offline"],cwd=consumer)
        run("external_build",[cargo,"build","--offline","--locked","--release"],cwd=consumer)
        graph=run("external_graph",[cargo,"tree","--locked","-e","normal,features"],cwd=consumer,capture_output=True).decode()
        if any(s in graph for s in ('aevotum-sdk feature "signing"','aevotum-node v','aevotum-vault v','aevotum-cli v','tokio v','reqwest v')):
            raise ValueError("Unexpected offline SDK dependency")
        (out/"external-features.txt").write_text(graph,encoding="utf-8")
        binary=consumer/"target/release"/("agreement-recipient"+ext)
        for label,n in (("original",1),("revision",2)):
            opening=run("synthetic_opening_"+label,[demo,"disclose-synthetic",str(n)],capture_output=True)
            record=e5["first_record" if n==1 else "revision_record"]
            cmd=[binary,folder/"final.agledger",end["trusted_genesis"],end["expected_endpoint"],record]
            actual=run("recipient_"+label,cmd,cwd=consumer,input=opening,capture_output=True)
            if actual.strip()!=(folder/(label+"-report.json")).read_bytes():raise ValueError("Consumer report mismatch")
            missing=subprocess.run(cmd,cwd=consumer,input=b"",capture_output=True)
            if missing.returncode!=1 or json.loads(missing.stdout)["outcome"]!="incomplete":raise ValueError("Missing disclosure misclassified")
            if n==1:
                different=subprocess.run(cmd,cwd=consumer,input=run("different_opening",[demo,"disclose-synthetic","2"],capture_output=True),capture_output=True)
                if different.returncode!=1 or json.loads(different.stdout)["document"]!="mismatch":raise ValueError("Changed document accepted")
    result={"passed":True,"profile":e5["profile"],"synthetic_member_processes":3,"terminal_approvals":tty_approvals,"external_recipient":True,"key_permissions_rejected":True,
            "original":read(folder/"original-report.json"),"revision":read(folder/"revision-report.json"),"e5":e5,
            "cargo_lock_sha256":hashlib.sha256((ROOT/"Cargo.lock").read_bytes()).hexdigest(),"timings_seconds":timings,"seconds":time.monotonic()-start}
    (out/"verification.json").write_text(json.dumps(result,indent=2)+"\n")
    print(f"Two parties, separate fee authorization, two rounds and {len(e5['controls'])} controls passed. {out}")

if __name__=="__main__":
    main()
