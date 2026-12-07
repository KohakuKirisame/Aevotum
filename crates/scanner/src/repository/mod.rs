//! Bounded, read-only source and lockfile discovery. Repository code is read as data.
use crate::{
    Error,
    cbom::{Document, SpecVersion, property},
};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use std::{io::Read, path::Path};
mod locks;
mod source;

const MAX_ENTRIES: usize = 150_000;
const MAX_DEPTH: usize = 64;
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 2048;
#[derive(Clone, Copy, Default)]
pub struct Options {
    pub spec_version: SpecVersion,
    pub include_vendored: bool,
}
#[derive(Default)]
struct Coverage {
    entries: usize,
    bytes: u64,
    sources: usize,
    locks: usize,
    skipped_dirs: usize,
    special: usize,
    binary: usize,
    unresolved: usize,
}

fn io_error() -> Error {
    Error::new("REPOSITORY_IO", "/repository")
}
fn limit() -> Error {
    Error::new("SCAN_LIMIT", "/repository")
}
fn pruned(name: &str, include_vendored: bool) -> bool {
    (name.starts_with('.') && name != ".github")
        || matches!(
            name,
            "target" | "build" | "dist" | "artifacts" | "__pycache__" | "coverage"
        )
        || (!include_vendored
            && matches!(
                name,
                "vendor" | "node_modules" | "third_party" | "third-party"
            ))
}
fn source_file(name: &str) -> bool {
    matches!(
        Path::new(name).extension().and_then(|s| s.to_str()),
        Some(
            "rs" | "py"
                | "java"
                | "kt"
                | "kts"
                | "swift"
                | "php"
                | "cpp"
                | "cxx"
                | "cc"
                | "c"
                | "h"
                | "hpp"
                | "go"
                | "js"
                | "cjs"
                | "mjs"
                | "jsx"
                | "ts"
                | "tsx"
                | "cs"
                | "rb"
                | "scala"
                | "m"
                | "mm"
                | "sol"
        )
    )
}

fn read_file(dir: &Dir, name: &str, remaining: u64) -> Result<Vec<u8>, Error> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = dir.open_with(name, &options).map_err(|_| io_error())?;
    let meta = file.metadata().map_err(|_| io_error())?;
    let cap = MAX_FILE_BYTES.min(remaining);
    if !meta.is_file() || meta.len() > cap {
        return Err(limit());
    }
    let mut bytes = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| io_error())?;
    if bytes.len() as u64 > cap {
        return Err(limit());
    }
    Ok(bytes)
}
fn walk(
    dir: &Dir,
    prefix: &str,
    depth: usize,
    options: Options,
    doc: &mut Document,
    c: &mut Coverage,
) -> Result<(), Error> {
    if depth > MAX_DEPTH {
        return Err(limit());
    }
    let mut names = Vec::new();
    for entry in dir.entries().map_err(|_| io_error())? {
        c.entries += 1;
        if c.entries > MAX_ENTRIES {
            return Err(limit());
        }
        let name = entry
            .map_err(|_| io_error())?
            .file_name()
            .into_string()
            .map_err(|_| Error::new("INVALID_PATH", "/repository"))?;
        if name.chars().any(char::is_control)
            || name.contains('\\')
            || prefix.len() + name.len() + 1 > MAX_PATH_BYTES
        {
            return Err(Error::new("INVALID_PATH", "/repository"));
        }
        names.push(name);
    }
    names.sort();
    for name in names {
        let meta = dir.symlink_metadata(&name).map_err(|_| io_error())?;
        if meta.is_symlink() {
            c.special += 1;
            continue;
        }
        #[cfg(windows)]
        {
            use cap_std::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                c.special += 1;
                continue;
            }
        }
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if meta.is_dir() {
            if pruned(&name, options.include_vendored) {
                c.skipped_dirs += 1;
                continue;
            }
            let child = dir.open_dir(&name).map_err(|_| io_error())?;
            walk(&child, &path, depth + 1, options, doc, c)?;
            continue;
        }
        if !meta.is_file() {
            c.special += 1;
            continue;
        }
        let lock = matches!(
            name.as_str(),
            "Cargo.lock" | "package-lock.json" | "npm-shrinkwrap.json"
        );
        if !lock && !source_file(&name) {
            continue;
        }
        let bytes = read_file(dir, &name, MAX_TOTAL_BYTES - c.bytes)?;
        c.bytes += bytes.len() as u64;
        let text = match std::str::from_utf8(&bytes) {
            Ok(t) if !bytes.contains(&0) => t,
            _ if !lock => {
                c.binary += 1;
                continue;
            }
            _ => return Err(Error::new("INVALID_LOCKFILE", "/repository/lockfile")),
        };
        if lock {
            c.locks += 1;
            c.unresolved += if name == "Cargo.lock" {
                locks::cargo(doc, &path, text)?
            } else {
                locks::npm(doc, &path, text)?
            };
        } else {
            c.sources += 1;
            source::scan(doc, &path, text)?;
        }
    }
    Ok(())
}

/// Scan an explicitly selected directory. Errors discard the whole in-memory result.
pub fn scan(root: &Path, options: Options) -> Result<Vec<u8>, Error> {
    let meta = std::fs::symlink_metadata(root).map_err(|_| io_error())?;
    if !meta.is_dir() {
        return Err(Error::new("INVALID_SCAN_ROOT", "/repository"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(Error::new("INVALID_SCAN_ROOT", "/repository"));
        }
    }
    let dir = Dir::open_ambient_dir(root, ambient_authority()).map_err(|_| io_error())?;
    let mut doc = Document::new(
        options.spec_version,
        "Repository cryptographic inventory",
        "static-source-and-lockfiles",
    );
    let mut c = Coverage::default();
    walk(&dir, "", 0, options, &mut doc, &mut c)?;
    doc.properties.extend([
        property("source-files",c.sources),property("lockfiles",c.locks),property("bytes-read",c.bytes),
        property("pruned-directories",c.skipped_dirs),property("skipped-special",c.special),property("skipped-binary",c.binary),
        property("unresolved-dependency-references",c.unresolved),property("include-vendored",options.include_vendored),
        property("detection","literal identifiers, including comments and strings; dependency names indicate provider families, not active parameter sets"),
    ]);
    doc.finish()
}
