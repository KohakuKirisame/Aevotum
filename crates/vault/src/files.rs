//! Bounded regular-file exchange. Private packages require owner-only access.
use crate::{Error, Result, keystore::MAX_KEYFILE_BYTES};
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
    #[cfg(not(unix))]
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
pub fn read_keyfile(path: &Path) -> Result<Vec<u8>> {
    read_file(path, MAX_KEYFILE_BYTES, true)
}
pub fn read_exchange(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    if maximum > crate::request::MAX_REQUEST_BYTES {
        return Err(Error::Limit);
    }
    read_file(path, maximum, false)
}
