//! Local public address labels. This module has no verifier or pin state.
use crate::workspace::Result;
use aevotum_sdk::core::decode_lower_hex;
use aevotum_vault::files::read_exchange;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};

const FILE: &str = "watch-addresses.json";
const LOCK: &str = "watch-addresses.lock";
const MAX_ENTRIES: usize = 128;
const MAX_BYTES: usize = 96 * 1024;
const INVALID: &str = "ADDRESS_BOOK_INVALID";
const IO: &str = "ADDRESS_BOOK_IO";
const LIMIT: &str = "ADDRESS_BOOK_LIMIT";
const CONFLICT: &str = "ADDRESS_BOOK_CONFLICT";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub network: String,
    pub chain_id: String,
    pub genesis: String,
    pub subject: String,
    pub alias: String,
}

fn valid_alias(s: &str) -> bool {
    s.len() <= 128
        && s.chars().count() <= 32
        && s.trim() == s
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' |
            '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

impl Entry {
    fn validate(&self) -> Result<()> {
        if decode_lower_hex::<32>(&self.chain_id).is_none()
            || decode_lower_hex::<48>(&self.genesis).is_none()
            || decode_lower_hex::<48>(&self.subject).is_none()
            || self.network != format!("aevotum-n1-{}", &self.chain_id[..32])
            || !valid_alias(&self.alias)
        {
            return Err(INVALID);
        }
        Ok(())
    }
    fn key(&self) -> (&str, &str, &str) {
        (&self.chain_id, &self.genesis, &self.subject)
    }
}

#[derive(Deserialize)]
struct Version {
    version: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Book {
    version: u64,
    entries: Vec<Entry>,
}

fn exists(path: &Path, directory: bool) -> Result<bool> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(IO),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(IO);
        }
    }
    if (directory && !metadata.is_dir()) || (!directory && !metadata.is_file()) {
        return Err(IO);
    }
    Ok(true)
}

fn lock(dir: &Path) -> Result<File> {
    let path = dir.join(LOCK);
    exists(&path, false)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(&path).map_err(|_| IO)?;
    let meta = file.metadata().map_err(|_| IO)?;
    if !meta.is_file() {
        return Err(IO);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(IO);
        }
    }
    file.try_lock().map_err(|e| match e {
        std::fs::TryLockError::WouldBlock => "ADDRESS_BOOK_BUSY",
        std::fs::TryLockError::Error(_) => IO,
    })?;
    Ok(file)
}

pub struct AddressBook(PathBuf);

impl AddressBook {
    /// The caller supplies the native application's local data directory.
    /// No path, filename or storage location is accepted over wallet IPC.
    pub fn new(dir: PathBuf) -> Result<Self> {
        if !dir.is_absolute()
            || dir
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(IO);
        }
        #[cfg(windows)]
        {
            use std::path::{Component, Prefix};
            if !matches!(dir.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
            {
                return Err(IO);
            }
        }
        Ok(Self(dir))
    }
    pub fn list(&self) -> Result<Vec<Entry>> {
        let path = self.0.join(FILE);
        if !exists(&self.0, true)? || !exists(&path, false)? {
            return Ok(Vec::new());
        }
        let data = read_exchange(&path, MAX_BYTES).map_err(|e| match e {
            aevotum_vault::Error::Limit => LIMIT,
            _ => IO,
        })?;
        let version: Version = serde_json::from_slice(&data).map_err(|_| INVALID)?;
        if version.version != 1 {
            return Err("ADDRESS_BOOK_VERSION");
        }
        let book: Book = serde_json::from_slice(&data).map_err(|_| INVALID)?;
        if book.entries.len() > MAX_ENTRIES {
            return Err(LIMIT);
        }
        let mut keys = BTreeSet::new();
        for entry in &book.entries {
            entry.validate()?;
            if !keys.insert(entry.key()) {
                return Err(INVALID);
            }
        }
        Ok(book.entries)
    }
    fn write(&self, entries: Vec<Entry>) -> Result<Vec<Entry>> {
        let book = Book {
            version: 1,
            entries,
        };
        let bytes = serde_json::to_vec(&book).map_err(|_| IO)?;
        if bytes.len() > MAX_BYTES {
            return Err(LIMIT);
        }
        let mut tmp = tempfile::NamedTempFile::new_in(&self.0).map_err(|_| IO)?;
        tmp.write_all(&bytes)
            .and_then(|_| tmp.as_file().sync_all())
            .map_err(|_| IO)?;
        tmp.persist(self.0.join(FILE)).map_err(|_| IO)?;
        #[cfg(unix)]
        File::open(&self.0)
            .and_then(|d| d.sync_all())
            .map_err(|_| IO)?;
        Ok(book.entries)
    }
    pub fn save(&self, entry: Entry, expected: Option<&str>) -> Result<Vec<Entry>> {
        entry.validate()?;
        if expected.is_some_and(|s| !valid_alias(s)) {
            return Err(INVALID);
        }
        if !exists(&self.0, true)? {
            if expected.is_some() {
                return Err(CONFLICT);
            }
            let mut dir = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                dir.mode(0o700);
            }
            dir.recursive(true).create(&self.0).map_err(|_| IO)?;
            if !exists(&self.0, true)? {
                return Err(IO);
            }
        }
        let _lock = lock(&self.0)?;
        let mut entries = self.list()?;
        if let Some(old) = entries.iter_mut().find(|e| e.key() == entry.key()) {
            if old == &entry {
                return Ok(entries);
            }
            if Some(old.alias.as_str()) != expected {
                return Err(CONFLICT);
            }
            *old = entry;
        } else {
            if expected.is_some() {
                return Err(CONFLICT);
            }
            if entries.len() >= MAX_ENTRIES {
                return Err(LIMIT);
            }
            entries.push(entry);
        }
        self.write(entries)
    }
    pub fn remove(&self, entry: &Entry) -> Result<Vec<Entry>> {
        entry.validate()?;
        if !exists(&self.0, true)? || !exists(&self.0.join(FILE), false)? {
            return Ok(Vec::new());
        }
        let _lock = lock(&self.0)?;
        let mut entries = self.list()?;
        if let Some(i) = entries.iter().position(|e| e.key() == entry.key()) {
            if &entries[i] != entry {
                return Err(CONFLICT);
            }
            entries.remove(i);
            return self.write(entries);
        }
        Ok(entries)
    }
}
