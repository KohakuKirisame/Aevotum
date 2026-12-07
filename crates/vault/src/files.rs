//! Bounded regular-file exchange. Private packages require owner-only access.
use crate::{Error, Result};
use std::{fs::File, io::Read, path::Path};

fn read_file(path: &Path, maximum: usize, private: bool) -> Result<Vec<u8>> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| Error::Io)?;
        File::from(fd)
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        // Open the selected reparse point itself. Never follow it to a different file.
        let file = File::options()
            .read(true)
            .share_mode(1) // FILE_SHARE_READ: the selected object cannot be replaced or written during inspection.
            .custom_flags(0x0020_0000)
            .open(path)
            .map_err(|_| Error::Io)?;
        if file.metadata().map_err(|_| Error::Io)?.file_attributes() & 0x400 != 0 {
            return Err(Error::Io);
        }
        if private {
            windows_key_acl(path)?;
        }
        file
    };
    #[cfg(not(any(unix, windows)))]
    let file = {
        if private {
            return Err(Error::Unsupported);
        }
        File::open(path).map_err(|_| Error::Io)?
    };
    let meta = file.metadata().map_err(|_| Error::Io)?;
    if !meta.is_file() {
        return Err(Error::Io);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if private && meta.permissions().mode() & 0o077 != 0 {
            return Err(Error::Permissions);
        }
    }
    if meta.len() > maximum as u64 {
        return Err(Error::Limit);
    }
    let mut bytes = Vec::new();
    file.take((maximum as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)?;
    if bytes.len() > maximum {
        return Err(Error::Limit);
    }
    Ok(bytes)
}
#[cfg(feature = "custody")]
pub fn read_keyfile(path: &Path) -> Result<Vec<u8>> {
    read_file(path, crate::keystore::MAX_KEYFILE_BYTES, true)
}
#[cfg(feature = "agreements")]
pub fn read_agreement_file(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    if maximum > aevotum_sdk::evidence::agreements::MAX_REQUEST_BYTES {
        return Err(Error::Limit);
    }
    read_file(path, maximum, false)
}
pub fn read_exchange(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    if maximum > crate::request::MAX_REQUEST_BYTES {
        return Err(Error::Limit);
    }
    read_file(path, maximum, false)
}

#[cfg(windows)]
fn windows_key_acl(path: &Path) -> Result<()> {
    use std::{
        os::windows::process::CommandExt,
        process::{Command, Stdio},
    };
    // Fixed local ACL query. The selected path is data and no password or key material enters the helper.
    let system = std::env::var_os("SystemRoot").ok_or(Error::Permissions)?;
    let shell = Path::new(&system).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let script = r#"$ErrorActionPreference='Stop'
$acl=[System.IO.File]::GetAccessControl($env:AEVOTUM_KEY_ACL_PATH)
$sid=[System.Security.Principal.SecurityIdentifier]
$me=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if($acl.GetOwner($sid).Value -ne $me){exit 2}
$rules=@($acl.GetAccessRules($true,$true,$sid))
if(!$rules.Count){exit 3}
foreach($rule in $rules){if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @($me,'S-1-5-18','S-1-5-32-544')){exit 4}}
exit 0"#;
    let status = Command::new(shell)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("AEVOTUM_KEY_ACL_PATH", path)
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| Error::Permissions)?;
    if status.success() {
        Ok(())
    } else {
        Err(Error::Permissions)
    }
}
