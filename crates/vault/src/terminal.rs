//! Interactive input is read only from the controlling terminal.
use crate::{
    Error, Result,
    keystore::{MAX_PASSWORD_BYTES, MIN_NEW_PASSWORD_BYTES},
};
use zeroize::Zeroizing;

#[cfg(unix)]
mod unix {
    use super::*;
    use rustix::termios::{
        LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
    };
    use std::{
        fs::{File, OpenOptions},
        io::{Read, Write},
    };

    pub struct Terminal(File);
    struct Restore<'a> {
        tty: &'a File,
        previous: Option<Termios>,
    }
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            if let Some(previous) = &self.previous {
                let _ = tcsetattr(self.tty, OptionalActions::Flush, previous);
            }
        }
    }
    impl Terminal {
        pub fn open() -> Result<Self> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .map_err(|_| Error::Terminal)?;
            tcgetattr(&file).map_err(|_| Error::Terminal)?;
            Ok(Self(file))
        }
        pub fn display(&mut self, text: &str) -> Result<()> {
            self.0
                .write_all(text.as_bytes())
                .and_then(|_| self.0.flush())
                .map_err(|_| Error::Terminal)
        }
        pub fn password(&mut self, prompt: &str) -> Result<Zeroizing<Vec<u8>>> {
            let previous = tcgetattr(&self.0).map_err(|_| Error::Terminal)?;
            let mut hidden = previous.clone();
            hidden.local_modes.remove(
                LocalModes::ECHO
                    | LocalModes::ECHONL
                    | LocalModes::ICANON
                    | LocalModes::ISIG
                    | LocalModes::IEXTEN,
            );
            hidden.special_codes[SpecialCodeIndex::VMIN] = 1;
            hidden.special_codes[SpecialCodeIndex::VTIME] = 0;
            tcsetattr(&self.0, OptionalActions::Flush, &hidden).map_err(|_| Error::Terminal)?;
            let mut restore = Restore {
                tty: &self.0,
                previous: Some(previous),
            };
            let mut tty = &self.0;
            tty.write_all(prompt.as_bytes())
                .and_then(|_| tty.flush())
                .map_err(|_| Error::Terminal)?;
            let mut password = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_BYTES));
            let mut octet = Zeroizing::new([0u8; 1]);
            let mut invalid = false;
            loop {
                tty.read_exact(octet.as_mut())
                    .map_err(|_| Error::Terminal)?;
                match octet[0] {
                    b'\n' | b'\r' => break,
                    3 | 4 | 26 => return Err(Error::Cancelled),
                    // Consume the remainder of a rejected line with echo still disabled.
                    _ if invalid => continue,
                    8 | 127 => {
                        // Erase one complete UTF-8 character.
                        while let Some(last) = password.pop() {
                            if last & 0xc0 != 0x80 {
                                break;
                            }
                        }
                    }
                    0..=31 => invalid = true,
                    b if password.len() < MAX_PASSWORD_BYTES => password.push(b),
                    _ => invalid = true,
                }
            }
            // Surface restoration errors on the normal path; Drop also protects early returns.
            tcsetattr(
                restore.tty,
                OptionalActions::Flush,
                restore.previous.as_ref().expect("active terminal guard"),
            )
            .map_err(|_| Error::Terminal)?;
            restore.previous = None;
            drop(restore);
            self.display("\n")?;
            if invalid || password.is_empty() || std::str::from_utf8(&password).is_err() {
                return Err(Error::Password);
            }
            Ok(password)
        }
        /// Approval is public, line-bounded, and read from the same terminal that
        /// displayed the request. Piped stdin cannot supply approval.
        pub fn approval(&mut self, prompt: &str) -> Result<String> {
            self.display(prompt)?;
            let mut bytes = Vec::new();
            for _ in 0..=102 {
                let mut byte = [0];
                self.0
                    .read_exact(&mut byte)
                    .map_err(|_| Error::Confirmation)?;
                if byte[0] == b'\n' {
                    return String::from_utf8(bytes).map_err(|_| Error::Confirmation);
                }
                if !byte[0].is_ascii_graphic() && byte[0] != b' ' {
                    return Err(Error::Confirmation);
                }
                bytes.push(byte[0]);
            }
            Err(Error::Confirmation)
        }
    }
}
#[cfg(unix)]
pub use unix::Terminal;

#[cfg(not(unix))]
pub struct Terminal;
#[cfg(not(unix))]
impl Terminal {
    pub fn open() -> Result<Self> {
        Err(Error::Unsupported)
    }
    pub fn display(&mut self, _: &str) -> Result<()> {
        Err(Error::Unsupported)
    }
    pub fn password(&mut self, _: &str) -> Result<Zeroizing<Vec<u8>>> {
        Err(Error::Unsupported)
    }
    pub fn approval(&mut self, _: &str) -> Result<String> {
        Err(Error::Unsupported)
    }
}
impl Terminal {
    pub fn new_password(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        let first = self.password("New key password: ")?;
        if first.len() < MIN_NEW_PASSWORD_BYTES {
            return Err(Error::Password);
        }
        let second = self.password("Repeat new key password: ")?;
        if first.as_slice() != second.as_slice() {
            return Err(Error::Password);
        }
        Ok(first)
    }
}
