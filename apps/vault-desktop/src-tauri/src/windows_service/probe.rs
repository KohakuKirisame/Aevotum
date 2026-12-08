//! Compiled for the separate synthetic matrix executable.
use super::{Dialog, Host, Language, Native, PathBuf, Result, Zeroizing, io, serve};
use aevotum_vault::files::read_exchange;
use serde::{Deserialize, de::DeserializeOwned};
use std::collections::VecDeque;
use std::path::Path;

const MAX_PLAN_BYTES: usize = 1 << 20;
const PLAN: &str = "PROBE_PLAN";
const ORDER: &str = "PROBE_DIALOG_ORDER";

#[derive(Deserialize)]
struct Smoke {
    dialogs: Vec<(String, Option<String>)>,
}

enum Choices {
    Review {
        fixture: PathBuf,
        dialogs: VecDeque<(String, Option<String>)>,
    },
    Custody(VecDeque<(String, PathBuf)>),
}

fn parse<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = read_exchange(path, MAX_PLAN_BYTES).map_err(|_| PLAN)?;
    serde_json::from_slice(&bytes).map_err(|_| PLAN)
}

impl Choices {
    fn load(fixture: &Path, mode: &str) -> Result<Self> {
        match mode {
            "main" | "reopen" => {
                let Smoke { mut dialogs } = parse(&fixture.join("smoke.json"))?;
                if mode == "reopen" {
                    dialogs.truncate(2);
                    if !matches!(
                        dialogs.as_slice(),
                        [(a, Some(_)), (b, Some(_))] if a == "wallet-pin" && b == "wallet-proof"
                    ) {
                        return Err(PLAN);
                    }
                }
                Ok(Self::Review {
                    fixture: fixture.to_owned(),
                    dialogs: dialogs.into(),
                })
            }
            "custody" => {
                let plan: Vec<[String; 2]> = parse(&fixture.join("plan.json"))?;
                let dialogs = plan
                    .into_iter()
                    .filter(|[command, _]| matches!(command.as_str(), "open" | "save" | "cancel"))
                    .map(|[command, value]| (command, PathBuf::from(value)));
                Ok(Self::Custody(dialogs.collect()))
            }
            _ => Err(PLAN),
        }
    }

    fn exhausted(&self) -> bool {
        match self {
            Self::Review { dialogs, .. } => dialogs.is_empty(),
            Self::Custody(dialogs) => dialogs.is_empty(),
        }
    }
}

impl Native for Choices {
    fn choose(&mut self, dialog: Dialog, _: Language) -> Result<PathBuf> {
        match self {
            Self::Review { fixture, dialogs } => {
                let actual = match dialog {
                    Dialog::Input(kind) => kind.extension(),
                    Dialog::Checkpoint => "checkpoint",
                    Dialog::WalletPin => "wallet-pin",
                    Dialog::WalletProof => "wallet-proof",
                    Dialog::Report => "report",
                    _ => return Err(ORDER),
                };
                let (expected, path) = dialogs.pop_front().ok_or(ORDER)?;
                if expected != actual {
                    return Err(ORDER);
                }
                path.map(|name| fixture.join(name)).ok_or("CANCELLED")
            }
            Self::Custody(dialogs) => {
                let (actual, extension) = match dialog {
                    Dialog::CustodyInput(slot) => ("open", slot.extension()),
                    Dialog::CustodyOutput(extension, name) if name.ends_with(extension) => {
                        ("save", extension)
                    }
                    _ => return Err(ORDER),
                };
                let (expected, path) = dialogs.pop_front().ok_or(ORDER)?;
                if expected == "cancel" {
                    return Err("CANCELLED");
                }
                if expected != actual || !path.extension().is_some_and(|ext| ext == extension) {
                    return Err(ORDER);
                }
                Ok(path)
            }
        }
    }

    fn unlock(&mut self, _: usize, _: &str, _: Language) -> Result<Vec<Zeroizing<String>>> {
        Err("PROBE_NATIVE_UNLOCK")
    }
}

/// Runs only from the privately launched synthetic test example.
pub fn run() -> io::Result<()> {
    let fixture = std::env::var_os("AEVOTUM_DESKTOP_MATRIX_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::other(PLAN))?;
    let mode = std::env::var("AEVOTUM_DESKTOP_MATRIX_MODE").map_err(|_| io::Error::other(PLAN))?;
    let native = Choices::load(&fixture, &mode).map_err(io::Error::other)?;
    let mut host = Host::new(native, Some(fixture.join("wallet-profile")));
    serve(io::stdin().lock(), io::stdout().lock(), &mut host)?;
    if !host.native.exhausted() {
        return Err(io::Error::other(ORDER));
    }
    Ok(())
}
