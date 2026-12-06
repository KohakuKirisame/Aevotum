//! Exercise the actual terminal and file boundary on the supported Unix adapter.
#![cfg(unix)]
use std::{path::Path, process::Command};

#[test]
fn password_input_is_terminal_only_and_export_cannot_overwrite_a_key() {
    // All passwords and packages are ephemeral. The PTY driver checks ECHO
    // before each secret write, restoration after exit, and absence from output.
    let script = r#"
from pathlib import Path
import os, subprocess, sys, tempfile
sys.path.insert(0,sys.argv[1])
from vault_demo import terminal_command, new_password, NEW, REPEAT, UNLOCK
binary=sys.argv[2]
with tempfile.TemporaryDirectory() as d:
    root=Path(d); pack=root/'key.avkey'; public=root/'key.pub'; password=new_password()
    gen=[binary,'vault','keygen','00'*32,'01'*48,'02'*48,'spend','0','03'*32,'1',str(pack)]
    failed=subprocess.run(gen,input=password+b'\n'+password+b'\n',capture_output=True,start_new_session=True,timeout=10)
    assert failed.returncode==2 and b'TERMINAL_REQUIRED' in failed.stderr and not failed.stdout and password not in failed.stderr
    assert not pack.exists()
    terminal_command(gen,root,[(NEW,password,True),(REPEAT,password,True)])
    assert pack.stat().st_mode & 0o077 == 0
    before=pack.read_bytes()
    terminal_command([binary,'vault','public',pack,public],root,[(UNLOCK,new_password(),True)],expected=2,expected_error='UNLOCK_FAILED')
    assert not public.exists()
    terminal_command([binary,'vault','public',pack,public],root,[(UNLOCK,password,True)])
    assert len(public.read_bytes())==1952
    terminal_command(gen,root,[(NEW,password,True),(REPEAT,password,True)],expected=2,expected_error='FILE_IO')
    assert pack.read_bytes()==before
    pack.chmod(0o644)
    result=subprocess.run([binary,'vault','import',pack,str(root/'restore.avkey')],capture_output=True,start_new_session=True,timeout=5)
    assert result.returncode==2 and b'KEY_FILE_PERMISSIONS' in result.stderr
"#;
    let scripts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts");
    assert!(
        Command::new("python3")
            .args(["-c", script])
            .arg(scripts)
            .arg(env!("CARGO_BIN_EXE_aevotum"))
            .status()
            .unwrap()
            .success()
    );
}
#[test]
fn hostile_kdf_header_is_rejected_before_password_or_destination_creation() {
    let script = r#"
import subprocess,sys,tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as d:
    p=Path(d)/'invalid.avkey';out=Path(d)/'out.avkey'
    p.write_bytes(b'AEVOTUM/KEYSTORE/v1\n\x01\x13\x01'+b'\xff'*12)
    p.chmod(0o600)
    result=subprocess.run([sys.argv[1],'vault','import',p,out],capture_output=True,start_new_session=True,timeout=5)
    assert result.returncode==2 and result.stderr==b'vault/KDF_LIMIT\n' and not result.stdout and not out.exists()
"#;
    assert!(
        Command::new("python3")
            .args(["-c", script, env!("CARGO_BIN_EXE_aevotum")])
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn overlong_password_discards_even_a_delayed_suffix_with_echo_off() {
    let script = r#"
import errno,os,pty,select,sys,tempfile,termios,time
from pathlib import Path
with tempfile.TemporaryDirectory() as d:
    out=Path(d)/'invalid.avkey'
    pid,fd=pty.fork()
    if pid==0:
        binary=sys.argv[1]
        os.execv(binary,[binary,'vault','keygen','00'*32,'01'*48,'02'*48,'spend','0','03'*32,'1',str(out)])
    transcript=bytearray()
    try:
        deadline=time.monotonic()+10
        while b'New key password: ' not in transcript:
            assert time.monotonic()<deadline and select.select([fd],[],[],5)[0]
            transcript.extend(os.read(fd,4096))
        assert not termios.tcgetattr(fd)[3]&termios.ECHO
        os.write(fd,b'Z'*1025)
        time.sleep(0.1)
        assert not termios.tcgetattr(fd)[3]&termios.ECHO
        os.write(fd,b'PRIVATE-SYNTHETIC-DELAYED-SUFFIX\n')
        while True:
            assert select.select([fd],[],[],5)[0]
            try: part=os.read(fd,4096)
            except OSError as e:
                if e.errno==errno.EIO: break
                raise
            if not part:break
            transcript.extend(part)
        assert termios.tcgetattr(fd)[3]&termios.ECHO
        assert b'PRIVATE-SYNTHETIC' not in transcript and b'vault/PASSWORD_POLICY' in transcript
        assert not out.exists() and os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])==2
    finally:
        os.close(fd)
"#;
    assert!(
        Command::new("python3")
            .args(["-c", script, env!("CARGO_BIN_EXE_aevotum")])
            .status()
            .unwrap()
            .success()
    );
}
