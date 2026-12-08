//! Vault Windows Bridge v1. The native shell alone owns the child pipes and
//! assigns frame scopes from the authenticated window identity.
#[cfg(any(target_os = "macos", target_os = "windows"))]
use crate::unlock;

use crate::{
    address_book::{AddressBook, Entry},
    custody::{Action, Custody, Saved, Slot},
    dialogs::{Dialog, Language},
    wallet::Wallet,
    workspace::{Checkpoint, Kind, Result, Workspace},
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use std::{
    io::{self, Read, Write},
    path::PathBuf,
};
use zeroize::Zeroizing;

const PROTOCOL_VERSION: u8 = 1;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PASSWORD_BYTES: usize = aevotum_vault::keystore::MAX_PASSWORD_BYTES;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Main,
    Custody,
}

impl TryFrom<u8> for Scope {
    type Error = &'static str;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Main),
            1 => Ok(Self::Custody),
            _ => Err("WINDOW_SCOPE"),
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Command {
    SelectInput,
    SelectCheckpoint,
    ReviewInput,
    ExportReport,
    WalletPin,
    WalletVerify,
    WalletPrepare,
    WalletBookList,
    WalletBookSave,
    WalletBookRemove,
    OpenCustody,
    CustodySelect,
    CustodyReview,
    CustodyExecute,
    CustodyClear,
    CustodyCheckpoint,
    SetAppearance,
}

impl Command {
    fn authorize(self, scope: Scope) -> Result<()> {
        let expected = match self {
            Self::CustodySelect
            | Self::CustodyReview
            | Self::CustodyExecute
            | Self::CustodyClear
            | Self::CustodyCheckpoint => Scope::Custody,
            Self::SetAppearance => return Ok(()),
            _ => Scope::Main,
        };
        if scope == expected {
            Ok(())
        } else {
            Err("WINDOW_SCOPE")
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    v: u8,
    id: u32,
    command: &'a str,
    #[serde(borrow)]
    input: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileOptions {
    #[serde(default)]
    language: Language,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Select {
    kind: Kind,
    #[serde(default)]
    language: Language,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inspect {
    id: String,
    checkpoint: Checkpoint,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    request_id: String,
    #[serde(default)]
    language: Language,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Watch {
    subject: String,
    #[serde(default)]
    language: Language,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    subject: String,
    recipient: String,
    amount: String,
    expires_at_height: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveAddress {
    entry: Entry,
    expected_alias: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveAddress {
    entry: Entry,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CustodyFile {
    slot: Slot,
    #[serde(default)]
    language: Language,
}

#[derive(Default)]
struct Password(Zeroizing<String>);

impl<'de> Deserialize<'de> for Password {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(deserializer).map(|password| Self(Zeroizing::new(password)))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    action: Action,
    #[serde(default)]
    password: Password,
    #[serde(default)]
    height: String,
    #[serde(default)]
    subject: String,
    #[serde(default, rename = "language")]
    _language: Language,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    ticket: String,
    answer: String,
    passwords: Vec<Password>,
    #[serde(default)]
    language: Language,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Appearance {
    System,
    Light,
    Dark,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ThemeChoice {
    theme: Appearance,
}

fn input<'a, T: Deserialize<'a>>(value: &'a RawValue) -> Result<T> {
    serde_json::from_str(value.get()).map_err(|_| "INVALID_REQUEST")
}

trait Native {
    fn choose(&mut self, dialog: Dialog, language: Language) -> Result<PathBuf>;
    fn unlock(
        &mut self,
        count: usize,
        review: &str,
        language: Language,
    ) -> Result<Vec<Zeroizing<String>>>;
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
struct System;

#[cfg(any(target_os = "macos", target_os = "windows"))]
impl Native for System {
    fn choose(&mut self, dialog: Dialog, language: Language) -> Result<PathBuf> {
        crate::dialogs::pick(dialog, language).ok_or("CANCELLED")
    }

    fn unlock(
        &mut self,
        count: usize,
        review: &str,
        language: Language,
    ) -> Result<Vec<Zeroizing<String>>> {
        unlock::passwords(count, review, language)
    }
}

struct Host<N> {
    native: N,
    address_directory: Option<PathBuf>,
    workspace: Workspace,
    custody: Custody,
    wallet: Wallet,
}

impl<N: Native> Host<N> {
    fn new(native: N, address_directory: Option<PathBuf>) -> Self {
        Self {
            native,
            address_directory,
            workspace: Workspace::default(),
            custody: Custody::default(),
            wallet: Wallet::default(),
        }
    }

    fn addresses(&self) -> Result<AddressBook> {
        AddressBook::new(self.address_directory.clone().ok_or("ADDRESS_BOOK_IO")?)
    }

    fn review_custody(&mut self, request: Prepare) -> Result<crate::custody::Preview> {
        if request.password.0.len() > MAX_PASSWORD_BYTES
            || request.height.len() > 20
            || request.subject.len() > 96
        {
            return Err("RESOURCE_LIMIT");
        }
        if request.action == Action::N1Payment {
            if !request.password.0.is_empty()
                || !request.height.is_empty()
                || !request.subject.is_empty()
            {
                return Err("WALLET_INVALID_INPUT");
            }
            self.wallet.stage_payment(&mut self.custody);
        }
        self.custody.prepare(
            request.action,
            request.password.0,
            &request.height,
            &request.subject,
        )
    }

    fn execute_custody(&mut self, request: Approval) -> Result<Saved> {
        let Approval {
            ticket,
            answer,
            passwords,
            language,
        } = request;
        if passwords.len() > 2
            || passwords
                .iter()
                .any(|secret| secret.0.len() > MAX_PASSWORD_BYTES)
            || ticket.len() > 160
            || answer.len() > 10
        {
            return Err("RESOURCE_LIMIT");
        }
        let action = self.custody.authorized_output(&ticket, &answer)?;
        if action == Action::N1Payment && !passwords.is_empty() {
            return Err("WALLET_INVALID_INPUT");
        }
        let (extension, name) = action.output();
        let path = self
            .native
            .choose(Dialog::CustodyOutput(extension, name), language)
            .or_else(|error| {
                self.custody.invalidate()?;
                Err(error)
            })?;
        let secrets = if action == Action::N1Payment {
            let count = self.custody.n1_key_count();
            let review = self.custody.n1_review()?;
            self.native
                .unlock(count, &review, language)
                .or_else(|error| {
                    self.custody.invalidate()?;
                    Err(error)
                })?
        } else {
            passwords.into_iter().map(|secret| secret.0).collect()
        };
        let saved = self.custody.execute(&ticket, &answer, secrets, &path)?;
        if action == Action::N1Payment {
            self.wallet.finish_payment();
        }
        Ok(saved)
    }

    fn dispatch(&mut self, id: u32, command: Command, raw: &RawValue) -> Result<Vec<u8>> {
        match command {
            Command::SelectInput => {
                let Select { kind, language } = input(raw)?;
                let ticket = self.workspace.begin_selection()?;
                let path = self.native.choose(Dialog::Input(kind), language)?;
                let bytes = Workspace::read_selection(kind, &path)?;
                success(id, self.workspace.select(ticket, kind, &path, bytes)?)
            }
            Command::SelectCheckpoint => {
                let FileOptions { language } = input(raw)?;
                self.workspace.invalidate()?;
                let path = self.native.choose(Dialog::Checkpoint, language)?;
                success(id, Checkpoint::load(&path)?)
            }
            Command::ReviewInput => {
                let Inspect {
                    id: selection,
                    checkpoint,
                } = input(raw)?;
                let job = self.workspace.begin_review(&selection)?;
                let review = job.run(&checkpoint)?;
                success(id, self.workspace.finish(&job, review)?)
            }
            Command::ExportReport => {
                let Export {
                    request_id,
                    language,
                } = input(raw)?;
                self.workspace.report(&request_id)?;
                let path = self.native.choose(Dialog::Report, language)?;
                self.workspace.save(&request_id, &path)?;
                success(id, ())
            }
            Command::WalletPin => {
                let FileOptions { language } = input(raw)?;
                self.wallet.clear();
                self.custody.set_payment(None);
                let path = self.native.choose(Dialog::WalletPin, language)?;
                success(id, self.wallet.load_pin(&path)?)
            }
            Command::WalletVerify => {
                let Watch { subject, language } = input(raw)?;
                self.custody.set_payment(None);
                self.wallet.forget(&subject)?;
                let path = self.native.choose(Dialog::WalletProof, language)?;
                success(id, self.wallet.verify(&subject, &path)?)
            }
            Command::WalletPrepare => {
                let Transfer {
                    subject,
                    recipient,
                    amount,
                    expires_at_height,
                } = input(raw)?;
                self.custody.set_payment(None);
                success(
                    id,
                    self.wallet
                        .prepare(&subject, &recipient, &amount, &expires_at_height)?,
                )
            }
            Command::WalletBookList => {
                let Empty {} = input(raw)?;
                success(id, self.addresses()?.list()?)
            }
            Command::WalletBookSave => {
                let SaveAddress {
                    entry,
                    expected_alias,
                } = input(raw)?;
                success(
                    id,
                    self.addresses()?.save(entry, expected_alias.as_deref())?,
                )
            }
            Command::WalletBookRemove => {
                let RemoveAddress { entry } = input(raw)?;
                success(id, self.addresses()?.remove(&entry)?)
            }
            Command::OpenCustody => {
                let Empty {} = input(raw)?;
                success(id, ())
            }
            Command::CustodySelect => {
                let CustodyFile { slot, language } = input(raw)?;
                self.custody.begin_slot(slot)?;
                let path = self.native.choose(Dialog::CustodyInput(slot), language)?;
                success(id, self.custody.select(slot, &path)?)
            }
            Command::CustodyReview => success(id, self.review_custody(input(raw)?)?),
            Command::CustodyExecute => success(id, self.execute_custody(input(raw)?)?),
            Command::CustodyClear => {
                let Empty {} = input(raw)?;
                self.custody.reset()?;
                success(id, ())
            }
            Command::CustodyCheckpoint => {
                let FileOptions { language } = input(raw)?;
                let output = Dialog::CustodyOutput("json", "checkpoint.json");
                let path = self.native.choose(output, language)?;
                self.custody.save_checkpoint(&path)?;
                success(id, ())
            }
            Command::SetAppearance => {
                let ThemeChoice { theme: _theme } = input(raw)?;
                success(id, ())
            }
        }
    }

    fn reply(&mut self, scope: u8, data: &[u8]) -> Result<Vec<u8>> {
        use serde::de::value::{BorrowedStrDeserializer, Error};
        let Ok(request) = serde_json::from_slice::<Request<'_>>(data) else {
            return rejection(0, "INVALID_REQUEST");
        };
        if request.v != PROTOCOL_VERSION {
            return rejection(request.id, "BRIDGE_VERSION");
        }
        let response = (|| {
            let scope = Scope::try_from(scope)?;
            let name = BorrowedStrDeserializer::<Error>::new(request.command);
            let command = Command::deserialize(name).map_err(|_| "UNKNOWN_COMMAND")?;
            command.authorize(scope)?;
            self.dispatch(request.id, command, request.input)
        })();
        response.or_else(|code| rejection(request.id, code))
    }
}

struct Capped(Vec<u8>);

impl Write for Capped {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_RESPONSE_BYTES - self.0.len() {
            return Err(io::Error::other("response exceeds bound"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Serialize)]
struct Success<T> {
    v: u8,
    id: u32,
    ok: bool,
    value: T,
}

#[derive(Serialize)]
struct Rejection {
    v: u8,
    id: u32,
    ok: bool,
    error: &'static str,
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut buffer = Capped(Vec::new());
    serde_json::to_writer(&mut buffer, value).map_err(|_| "RESOURCE_LIMIT")?;
    Ok(buffer.0)
}

fn success<T: Serialize>(id: u32, value: T) -> Result<Vec<u8>> {
    encode(&Success {
        v: PROTOCOL_VERSION,
        id,
        ok: true,
        value,
    })
}

fn rejection(id: u32, error: &'static str) -> Result<Vec<u8>> {
    encode(&Rejection {
        v: PROTOCOL_VERSION,
        id,
        ok: false,
        error,
    })
}

/// Reads one bounded frame at a time. Truncated or oversize frames terminate
/// the pipe without guessing where another trusted request might start.
fn serve(
    mut source: impl Read,
    mut target: impl Write,
    host: &mut Host<impl Native>,
) -> io::Result<()> {
    loop {
        let mut header = [0; 5];
        match source.read_exact(&mut header[..1]) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }
        source.read_exact(&mut header[1..])?;
        let size = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        if size == 0 || size > MAX_REQUEST_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid request size",
            ));
        }
        let mut bytes = Zeroizing::new(vec![0; size]);
        source.read_exact(&mut bytes)?;
        let reply = host.reply(header[4], &bytes).map_err(io::Error::other)?;
        drop(bytes);
        target.write_all(&(reply.len() as u32).to_be_bytes())?;
        target.write_all(&reply)?;
        target.flush()?;
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn local_address_directory() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let parent = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    #[cfg(target_os = "macos")]
    let parent = PathBuf::from(std::env::var_os("HOME")?).join("Library/Application Support");
    parent
        .is_absolute()
        .then(|| parent.join("org.aevotum.vault.desktop"))
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub fn run_stdio() -> io::Result<()> {
    use std::io::IsTerminal;

    let source = io::stdin();
    let target = io::stdout();
    if source.is_terminal() || target.is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "redirected pipes required",
        ));
    }
    serve(
        source.lock(),
        target.lock(),
        &mut Host::new(System, local_address_directory()),
    )
}

#[cfg(feature = "windows-service-probe")]
pub mod probe;
#[cfg(test)]
mod tests;
