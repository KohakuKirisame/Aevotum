//! System-owned password entry for N1. Only public, native-generated review
//! text travels into the dialog; its answer stays in native memory.
use super::Language;
use crate::workspace::Result;
use aevotum_vault::keystore::MAX_PASSWORD_BYTES;
use std::{
    io::Read,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
fn command(prompt: &str, title: &str) -> Result<Command> {
    let script = "on run argv\nset r to display dialog (item 1 of argv) with title (item 2 of argv) default answer \"\" with hidden answer buttons {\"Cancel\", \"OK\"} default button \"OK\" cancel button \"Cancel\"\nreturn text returned of r\nend run";
    let mut c = Command::new("/usr/bin/osascript");
    c.args(["-e", script, "--", prompt, title]);
    Ok(c)
}
#[cfg(target_os = "windows")]
fn command(prompt: &str, title: &str) -> Result<Command> {
    use std::{os::windows::process::CommandExt, path::Path};
    let system = std::env::var_os("SystemRoot").ok_or("WINDOW_UNAVAILABLE")?;
    let exe = Path::new(&system).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let script = r#"
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$f=New-Object Windows.Forms.Form
$f.Text=$env:AEVOTUM_UNLOCK_TITLE
$f.Width=760
$f.Height=540
$f.StartPosition='CenterScreen'
$f.TopMost=$true
$review=New-Object Windows.Forms.TextBox
$review.Multiline=$true
$review.ReadOnly=$true
$review.ScrollBars='Vertical'
$review.SetBounds(14,14,710,365)
$review.Text=($env:AEVOTUM_UNLOCK_REVIEW -replace "\n", "`r`n")
$key=New-Object Windows.Forms.TextBox
$key.UseSystemPasswordChar=$true
$key.MaxLength=1024
$key.SetBounds(14,392,710,32)
$ok=New-Object Windows.Forms.Button
$ok.Text='OK'
$ok.SetBounds(530,432,90,32)
$ok.DialogResult=[Windows.Forms.DialogResult]::OK
$cancel=New-Object Windows.Forms.Button
$cancel.Text='Cancel'
$cancel.SetBounds(634,432,90,32)
$cancel.DialogResult=[Windows.Forms.DialogResult]::Cancel
$f.AcceptButton=$ok
$f.CancelButton=$cancel
$f.Controls.AddRange(@($review,$key,$ok,$cancel))
$f.Add_Shown({[void]$key.Focus()})
if($f.ShowDialog() -ne [Windows.Forms.DialogResult]::OK){exit 2}
$stdout=[Console]::OpenStandardOutput()
$bytes=[Text.Encoding]::UTF8.GetBytes($key.Text)
$stdout.Write($bytes,0,$bytes.Length)
$key.Clear()
[Array]::Clear($bytes,0,$bytes.Length)
$f.Dispose()
"#;
    let mut c = Command::new(exe);
    c.args(["-STA", "-NoProfile", "-NonInteractive", "-Command", script])
        .env("AEVOTUM_UNLOCK_REVIEW", prompt)
        .env("AEVOTUM_UNLOCK_TITLE", title)
        .creation_flags(0x08000000);
    Ok(c)
}

pub(super) fn passwords(
    count: usize,
    summary: &str,
    lang: Language,
) -> Result<Vec<Zeroizing<String>>> {
    let mut answers = Vec::with_capacity(count);
    let title = lang.text(
        "Aevotum · Authorize N1 payment",
        "Aevotum · 授权 N1 付款",
        "Aevotum · 授權 N1 付款",
    );
    let instruction = lang.text(
        "Review and unlock key",
        "核对付款并解锁钥包",
        "核對付款並解鎖鑰包",
    );
    for i in 1..=count {
        let prompt = format!("{summary}\n\n{instruction} {i}/{count}");
        let mut child = command(&prompt, title)?
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| "WINDOW_UNAVAILABLE")?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_BYTES + 2));
        let read = child
            .stdout
            .take()
            .ok_or("HOST_FAILURE")?
            .take((MAX_PASSWORD_BYTES + 2) as u64)
            .read_to_end(&mut bytes);
        if read.is_err() || bytes.len() > MAX_PASSWORD_BYTES + 1 {
            let _ = child.kill();
            let _ = child.wait();
            return Err("PASSWORD_POLICY");
        }
        if !child.wait().map_err(|_| "HOST_FAILURE")?.success() {
            return Err("CANCELLED");
        }
        #[cfg(target_os = "macos")]
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
        }
        if bytes.is_empty() || bytes.len() > MAX_PASSWORD_BYTES {
            return Err("PASSWORD_POLICY");
        }
        let password = std::str::from_utf8(&bytes).map_err(|_| "PASSWORD_POLICY")?;
        answers.push(Zeroizing::new(password.to_owned()));
    }
    Ok(answers)
}
