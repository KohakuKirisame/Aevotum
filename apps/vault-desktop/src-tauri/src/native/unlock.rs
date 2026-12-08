//! System-owned password entry for N1. Only public, native-generated review
//! text travels into the dialog; its answer stays in native memory.
use crate::dialogs::Language;
use crate::workspace::Result;
use aevotum_vault::keystore::MAX_PASSWORD_BYTES;
#[cfg(target_os = "windows")]
use std::{
    io::Read,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
fn read_password(
    review: &str,
    title: &str,
    instruction: &str,
    lang: Language,
) -> Result<Zeroizing<String>> {
    use objc2_app_kit::{
        NSAccessibility, NSAlert, NSAlertFirstButtonReturn, NSScrollView, NSSecureTextField,
        NSTextView, NSView, NSWritingDirection,
    };
    use objc2_foundation::{NSPoint, NSRect, NSSize, NSString, NSUTF8StringEncoding, ns_string};

    // The signing job is on the blocking worker. AppKit handles its own modal
    // event loop on the Vault main thread; no custody lock is held here.
    dispatch2::run_on_main(|mtm| {
        let title = NSString::from_str(title);
        let alert = NSAlert::new(mtm);
        alert.setMessageText(&title);
        alert.setInformativeText(&NSString::from_str(instruction));
        let confirm = alert.addButtonWithTitle(&NSString::from_str(lang.label("native.confirm")));
        confirm.setAccessibilityIdentifier(Some(ns_string!("aevotum-n1-unlock-confirm")));
        alert
            .addButtonWithTitle(&NSString::from_str(lang.label("native.cancel")))
            .setKeyEquivalent(ns_string!("\u{1b}"));

        let rect = |y, height| NSRect::new(NSPoint::new(0.0, y), NSSize::new(360.0, height));
        let form = NSView::initWithFrame(mtm.alloc(), rect(0.0, 187.0));
        let scroll = NSScrollView::initWithFrame(mtm.alloc(), rect(33.0, 154.0));
        scroll.setHasVerticalScroller(true);
        let review_text = NSTextView::initWithFrame(
            mtm.alloc(),
            NSRect::new(NSPoint::ZERO, scroll.contentSize()),
        );
        review_text.setEditable(false);
        review_text.setRichText(false);
        review_text.setVerticallyResizable(true);
        review_text.setString(&NSString::from_str(review));
        if matches!(lang, Language::Arabic) {
            review_text.setBaseWritingDirection(NSWritingDirection::RightToLeft);
        }
        scroll.setDocumentView(Some(&review_text));
        form.addSubview(&scroll);

        let field = NSSecureTextField::initWithFrame(mtm.alloc(), rect(0.0, 24.0));
        field.setAccessibilityIdentifier(Some(ns_string!("aevotum-n1-unlock-password")));
        field.setAccessibilityLabel(Some(&NSString::from_str(instruction)));
        form.addSubview(&field);
        alert.setAccessoryView(Some(&form));

        let window = alert.window();
        window.setTitle(&title);
        window.setAccessibilityIdentifier(Some(ns_string!("aevotum-n1-unlock")));
        window.setInitialFirstResponder(Some(&field));
        if alert.runModal() != NSAlertFirstButtonReturn {
            field.setStringValue(ns_string!(""));
            return Err("CANCELLED");
        }
        field.validateEditing();
        let value = field.stringValue();
        field.setStringValue(ns_string!(""));
        if !(1..=MAX_PASSWORD_BYTES)
            .contains(&value.lengthOfBytesUsingEncoding(NSUTF8StringEncoding))
        {
            return Err("PASSWORD_POLICY");
        }
        Ok(Zeroizing::new(value.to_string()))
    })
}
#[cfg(target_os = "windows")]
fn command(prompt: &str, title: &str, lang: Language) -> Result<Command> {
    use std::{os::windows::process::CommandExt, path::Path};
    let system = std::env::var_os("SystemRoot").ok_or("WINDOW_UNAVAILABLE")?;
    let exe = Path::new(&system).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let script = r#"
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$f=New-Object Windows.Forms.Form
$f.Text=$env:AEVOTUM_UNLOCK_TITLE
if($env:AEVOTUM_UNLOCK_RTL -eq '1'){$f.RightToLeft='Yes';$f.RightToLeftLayout=$true}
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
$ok.Text=$env:AEVOTUM_UNLOCK_OK
$ok.SetBounds(530,432,90,32)
$ok.DialogResult=[Windows.Forms.DialogResult]::OK
$cancel=New-Object Windows.Forms.Button
$cancel.Text=$env:AEVOTUM_UNLOCK_CANCEL
$cancel.SetBounds(634,432,90,32)
$cancel.DialogResult=[Windows.Forms.DialogResult]::Cancel
$f.AcceptButton=$ok
$f.CancelButton=$cancel
$f.Controls.AddRange(@($review,$key,$ok,$cancel))
$f.Add_Shown({[void]$key.Focus()})
$parentPipe=[Console]::OpenStandardInput()
$sentinel=New-Object byte[] 1
$parentClosed=$parentPipe.ReadAsync($sentinel,0,1)
$parentWatch=New-Object Windows.Forms.Timer
$parentWatch.Interval=125
$parentWatch.Add_Tick({
    if($parentClosed.IsCompleted){
        $parentWatch.Stop()
        $key.Clear()
        $f.DialogResult=[Windows.Forms.DialogResult]::Cancel
        $f.Close()
    }
})
$parentWatch.Start()
$bytes=$null
try{
    if($f.ShowDialog() -ne [Windows.Forms.DialogResult]::OK -or $parentClosed.IsCompleted){exit 2}
    $stdout=[Console]::OpenStandardOutput()
    $bytes=[Text.Encoding]::UTF8.GetBytes($key.Text)
    $stdout.Write($bytes,0,$bytes.Length)
}
finally{
    $parentWatch.Dispose()
    $key.Clear()
    if($null -ne $bytes){[Array]::Clear($bytes,0,$bytes.Length)}
    $f.Dispose()
}
"#;
    let mut c = Command::new(exe);
    c.args(["-STA", "-NoProfile", "-NonInteractive", "-Command", script])
        .env("AEVOTUM_UNLOCK_REVIEW", prompt)
        .env("AEVOTUM_UNLOCK_TITLE", title)
        .env("AEVOTUM_UNLOCK_OK", lang.label("native.confirm"))
        .env("AEVOTUM_UNLOCK_CANCEL", lang.label("native.cancel"))
        .env(
            "AEVOTUM_UNLOCK_RTL",
            if matches!(lang, Language::Arabic) {
                "1"
            } else {
                "0"
            },
        )
        .creation_flags(0x08000000);
    Ok(c)
}

#[cfg(target_os = "windows")]
fn read_password(
    summary: &str,
    title: &str,
    instruction: &str,
    lang: Language,
) -> Result<Zeroizing<String>> {
    let prompt = format!("{summary}\n\n{instruction}");
    let mut child = command(&prompt, title, lang)?
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| "WINDOW_UNAVAILABLE")?;
    // The modal helper treats EOF on this unused pipe as dismissal. Taking
    // ownership keeps Child::wait from closing it while the user is deciding.
    let _parent_watch = child.stdin.take().ok_or("HOST_FAILURE")?;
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
    if bytes.is_empty() || bytes.len() > MAX_PASSWORD_BYTES {
        return Err("PASSWORD_POLICY");
    }
    let password = std::str::from_utf8(&bytes).map_err(|_| "PASSWORD_POLICY")?;
    Ok(Zeroizing::new(password.to_owned()))
}

pub(super) fn passwords(
    count: usize,
    summary: &str,
    lang: Language,
) -> Result<Vec<Zeroizing<String>>> {
    let mut answers = Vec::with_capacity(count);
    let title = lang.label("native.unlockTitle");
    let instruction = lang.label("native.unlockKey");
    let review = lang.review(summary);
    for i in 1..=count {
        let instruction = format!("{instruction} {i}/{count}");
        answers.push(read_password(&review, title, &instruction, lang)?);
    }
    Ok(answers)
}
