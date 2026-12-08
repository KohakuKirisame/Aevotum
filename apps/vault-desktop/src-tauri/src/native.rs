mod unlock;
use crate::address_book::{AddressBook, Entry};
use crate::custody::{Action, Custody, Preview, Saved, Slot};
use crate::workspace::{Checkpoint, Kind, Result, Review, Selection, Workspace};
use serde::Deserialize;
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};
use tauri::Manager;
use tauri::{State, WebviewWindowBuilder, Wry, webview::NewWindowResponse};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug)]
pub enum Dialog {
    Input(Kind),
    Checkpoint,
    WalletPin,
    WalletProof,
    Report,
    CustodyInput(Slot),
    CustodyOutput(&'static str, &'static str),
}

#[derive(Clone, Copy, Default, Deserialize)]
pub enum Language {
    #[default]
    #[serde(rename = "en")]
    English,
    #[serde(rename = "zh-Hans")]
    Simplified,
    #[serde(rename = "zh-Hant")]
    Traditional,
}

impl Language {
    fn text(
        self,
        en: &'static str,
        simplified: &'static str,
        traditional: &'static str,
    ) -> &'static str {
        match self {
            Self::English => en,
            Self::Simplified => simplified,
            Self::Traditional => traditional,
        }
    }
}

// The picker is the only source of paths. Its captions come from a closed locale enum.
pub fn pick(dialog: Dialog, lang: Language) -> Option<PathBuf> {
    let chooser = rfd::FileDialog::new();
    match dialog {
        Dialog::WalletPin => chooser
            .set_title(lang.text(
                "Select an independently authenticated N1 checkpoint",
                "选择独立认证的 N1 检查点",
                "選取獨立認證的 N1 檢查點",
            ))
            .add_filter("N1 checkpoint", &["json"])
            .pick_file(),
        Dialog::WalletProof => chooser
            .set_title(lang.text("Select the account proof", "选择账户证明", "選取帳戶證明"))
            .add_filter("N1 account proof", &["avproof"])
            .pick_file(),
        Dialog::CustodyInput(slot) => chooser
            .set_title(lang.text("Select custody input", "选择保管文件", "選取保管檔案"))
            .add_filter("Aevotum", &[slot.extension()])
            .pick_file(),
        Dialog::CustodyOutput(extension, name) => chooser
            .set_title(lang.text(
                "Save a new local file",
                "保存新的本地文件",
                "儲存新的本機檔案",
            ))
            .add_filter("Aevotum", &[extension])
            .set_file_name(name)
            .save_file(),
        Dialog::Input(kind) => chooser
            .set_title(lang.text(
                "Select a local input",
                "选择本地输入文件",
                "選取本機輸入檔案",
            ))
            .add_filter(
                lang.text("Aevotum file", "Aevotum 文件", "Aevotum 檔案"),
                &[kind.extension()],
            )
            .pick_file(),
        Dialog::Checkpoint => chooser
            .set_title(lang.text(
                "Select an independent checkpoint",
                "选择独立保存的检查点",
                "選取獨立保存的檢查點",
            ))
            .add_filter(lang.text("Checkpoint", "检查点", "檢查點"), &["json"])
            .pick_file(),
        Dialog::Report => chooser
            .set_title(lang.text(
                "Export VerificationReport v1",
                "导出核验报告 v1",
                "匯出核驗報告 v1",
            ))
            .add_filter(
                lang.text("JSON report", "JSON 报告", "JSON 報告"),
                &["json"],
            )
            .set_file_name("verification-report.json")
            .save_file(),
    }
}

struct Host {
    address_directory: Option<PathBuf>,
    address_worker: Arc<AtomicBool>,
    session: Mutex<Workspace>,
    custody: Mutex<Custody>,
    wallet: Mutex<crate::wallet::Wallet>,
    picker: Box<dyn Fn(Dialog, Language) -> Option<PathBuf> + Send + Sync>,
    dialog: Arc<AtomicBool>,
    worker: Arc<AtomicBool>,
}
impl Host {
    fn new(picker: impl Fn(Dialog, Language) -> Option<PathBuf> + Send + Sync + 'static) -> Self {
        Self {
            address_directory: None,
            address_worker: Arc::default(),
            session: Mutex::default(),
            custody: Mutex::default(),
            wallet: Mutex::default(),
            picker: Box::new(picker),
            dialog: Arc::default(),
            worker: Arc::default(),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, Workspace>> {
        self.session.lock().map_err(|_| "HOST_FAILURE")
    }
    fn wallet(&self) -> Result<MutexGuard<'_, crate::wallet::Wallet>> {
        self.wallet.lock().map_err(|_| "HOST_FAILURE")
    }
    fn custody(&self) -> Result<MutexGuard<'_, Custody>> {
        self.custody.lock().map_err(|_| "HOST_FAILURE")
    }
    fn choose(&self, dialog: Dialog, language: Language) -> Result<PathBuf> {
        (self.picker)(dialog, language).ok_or("CANCELLED")
    }
}
struct Permit(Arc<AtomicBool>);
impl Permit {
    fn take(flag: &Arc<AtomicBool>) -> Result<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .map_err(|_| "BUSY")?;
        Ok(Self(Arc::clone(flag)))
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

async fn work<T: Send + 'static>(
    permit: Permit,
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tauri::async_runtime::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|_| "HOST_FAILURE")?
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
struct FileOptions {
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

// Tauri supplies the invoking window. The caller cannot select a window by label.
#[tauri::command]
fn set_appearance(window: tauri::WebviewWindow, input: ThemeChoice) -> Result<()> {
    let theme = match input.theme {
        Appearance::System => None,
        Appearance::Light => Some(tauri::Theme::Light),
        Appearance::Dark => Some(tauri::Theme::Dark),
    };
    window.set_theme(theme).map_err(|_| "THEME_UNAVAILABLE")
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

fn address_book(app: &tauri::AppHandle, host: &Host) -> Result<AddressBook> {
    let path = match &host.address_directory {
        Some(dir) => dir.clone(),
        None => app
            .path()
            .app_local_data_dir()
            .map_err(|_| "ADDRESS_BOOK_IO")?,
    };
    AddressBook::new(path)
}
#[tauri::command]
async fn wallet_book_list(
    app: tauri::AppHandle,
    state: State<'_, Arc<Host>>,
) -> Result<Vec<Entry>> {
    let book = address_book(&app, &state)?;
    let permit = Permit::take(&state.address_worker).map_err(|_| "ADDRESS_BOOK_BUSY")?;
    work(permit, move || book.list()).await
}
#[tauri::command]
async fn wallet_book_save(
    app: tauri::AppHandle,
    state: State<'_, Arc<Host>>,
    input: SaveAddress,
) -> Result<Vec<Entry>> {
    let book = address_book(&app, &state)?;
    let permit = Permit::take(&state.address_worker).map_err(|_| "ADDRESS_BOOK_BUSY")?;
    work(permit, move || {
        book.save(input.entry, input.expected_alias.as_deref())
    })
    .await
}
#[tauri::command]
async fn wallet_book_remove(
    app: tauri::AppHandle,
    state: State<'_, Arc<Host>>,
    input: RemoveAddress,
) -> Result<Vec<Entry>> {
    let book = address_book(&app, &state)?;
    let permit = Permit::take(&state.address_worker).map_err(|_| "ADDRESS_BOOK_BUSY")?;
    work(permit, move || book.remove(&input.entry)).await
}

#[tauri::command]
async fn wallet_pin(state: State<'_, Arc<Host>>, input: FileOptions) -> Result<crate::wallet::Pin> {
    let host = Arc::clone(&state);
    let permit = Permit::take(&host.worker)?;
    let dialog = Permit::take(&host.dialog)?;
    host.wallet()?.clear();
    host.custody()?.set_payment(None);
    work(permit, move || {
        let _dialog = dialog;
        let path = host.choose(Dialog::WalletPin, input.language)?;
        host.wallet()?.load_pin(&path)
    })
    .await
}
#[tauri::command]
async fn wallet_verify(
    state: State<'_, Arc<Host>>,
    input: Watch,
) -> Result<crate::wallet::AccountView> {
    let host = Arc::clone(&state);
    let permit = Permit::take(&host.worker)?;
    let dialog = Permit::take(&host.dialog)?;
    host.custody()?.set_payment(None);
    host.wallet()?.forget(&input.subject)?;
    work(permit, move || {
        let _dialog = dialog;
        let path = host.choose(Dialog::WalletProof, input.language)?;
        host.wallet()?.verify(&input.subject, &path)
    })
    .await
}
#[tauri::command]
async fn wallet_prepare(
    state: State<'_, Arc<Host>>,
    input: Transfer,
) -> Result<crate::wallet::Draft> {
    let host = Arc::clone(&state);
    let permit = Permit::take(&host.worker)?;
    work(permit, move || {
        host.custody()?.set_payment(None);
        host.wallet()?.prepare(
            &input.subject,
            &input.recipient,
            &input.amount,
            &input.expires_at_height,
        )
    })
    .await
}

#[tauri::command]
async fn select_input(state: State<'_, Arc<Host>>, input: Select) -> Result<Selection> {
    let host = Arc::clone(&state);
    let permit = Permit::take(&host.dialog)?;
    let ticket = host.lock()?.begin_selection()?;
    work(permit, move || {
        let path = host.choose(Dialog::Input(input.kind), input.language)?;
        let bytes = Workspace::read_selection(input.kind, &path)?;
        host.lock()?.select(ticket, input.kind, &path, bytes)
    })
    .await
}

#[tauri::command]
async fn select_checkpoint(state: State<'_, Arc<Host>>, input: FileOptions) -> Result<Checkpoint> {
    let host = Arc::clone(&state);
    let permit = Permit::take(&host.dialog)?;
    host.lock()?.invalidate()?;
    work(permit, move || {
        Checkpoint::load(&host.choose(Dialog::Checkpoint, input.language)?)
    })
    .await
}

#[tauri::command]
async fn review_input(state: State<'_, Arc<Host>>, input: Inspect) -> Result<Review> {
    let host = Arc::clone(&state);
    let permit = Permit::take(&host.worker)?;
    let job = host.lock()?.begin_review(&input.id)?;
    work(permit, move || {
        let review = job.run(&input.checkpoint)?;
        host.lock()?.finish(&job, review)
    })
    .await
}

#[tauri::command]
async fn export_report(state: State<'_, Arc<Host>>, input: Export) -> Result<()> {
    let host = Arc::clone(&state);
    let permit = Permit::take(&host.dialog)?;
    host.lock()?.report(&input.request_id)?;
    work(permit, move || {
        let path = host.choose(Dialog::Report, input.language)?;
        // Recheck after the dialog; an intervening review may have superseded the report.
        host.lock()?.save(&input.request_id, &path)
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CustodyFile {
    slot: Slot,
    #[serde(default)]
    language: Language,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    action: Action,
    #[serde(default)]
    password: String,
    #[serde(default)]
    height: String,
    #[serde(default)]
    subject: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    ticket: String,
    answer: String,
    passwords: Vec<String>,
    #[serde(default)]
    language: Language,
}
fn custody_window(window: &tauri::WebviewWindow) -> Result<()> {
    if window.label() != "custody" {
        return Err("WINDOW_SCOPE");
    }
    Ok(())
}
#[tauri::command]
async fn open_custody(window: tauri::WebviewWindow) -> Result<()> {
    if window.label() != "main" {
        return Err("WINDOW_SCOPE");
    }
    let app = window.app_handle();
    if let Some(old) = app.get_webview_window("custody") {
        return old.set_focus().map_err(|_| "WINDOW_UNAVAILABLE");
    }
    let config = app
        .config()
        .app
        .windows
        .iter()
        .find(|c| c.label == "custody")
        .ok_or("WINDOW_UNAVAILABLE")?;
    crate::native::window(app, config)
        .and_then(|b| b.build())
        .map_err(|_| "WINDOW_UNAVAILABLE")?;
    Ok(())
}
#[tauri::command]
async fn custody_clear(window: tauri::WebviewWindow, state: State<'_, Arc<Host>>) -> Result<()> {
    custody_window(&window)?;
    state.custody()?.reset()
}
#[tauri::command]
async fn custody_select(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<Host>>,
    input: CustodyFile,
) -> Result<String> {
    custody_window(&window)?;
    let host = Arc::clone(&state);
    let permit = Permit::take(&host.worker)?;
    let dialog = Permit::take(&host.dialog)?;
    let ticket = host.custody()?.begin_slot(input.slot)?;
    work(permit, move || {
        let _dialog = dialog;
        let path = host.choose(Dialog::CustodyInput(input.slot), input.language)?;
        let mut session = host.custody()?;
        if session.revision() != ticket {
            return Err("STALE_REQUEST");
        }
        session.select(input.slot, &path)
    })
    .await
}
#[tauri::command]
async fn custody_review(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<Host>>,
    input: Prepare,
) -> Result<Preview> {
    custody_window(&window)?;
    let pw = Zeroizing::new(input.password);
    if pw.len() > 1024 || input.height.len() > 20 || input.subject.len() > 96 {
        return Err("RESOURCE_LIMIT");
    }
    let host = Arc::clone(&state);
    let permit = Permit::take(&host.worker)?;
    work(permit, move || {
        let mut session = host.custody()?;
        if input.action == Action::N1Payment {
            if !pw.is_empty() || !input.height.is_empty() || !input.subject.is_empty() {
                return Err("WALLET_INVALID_INPUT");
            }
            host.wallet()?.stage_payment(&mut session);
        }
        session.prepare(input.action, pw, &input.height, &input.subject)
    })
    .await
}
#[tauri::command]
async fn custody_execute(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<Host>>,
    input: Approval,
) -> Result<Saved> {
    custody_window(&window)?;
    let passwords: Vec<_> = input.passwords.into_iter().map(Zeroizing::new).collect();
    if passwords.len() > 2
        || passwords.iter().any(|s| s.len() > 1024)
        || input.ticket.len() > 160
        || input.answer.len() > 10
    {
        return Err("RESOURCE_LIMIT");
    }
    let host = Arc::clone(&state);
    let permit = Permit::take(&host.worker)?;
    let dialog = Permit::take(&host.dialog)?;
    let action = host
        .custody()?
        .authorized_output(&input.ticket, &input.answer)?;
    work(permit, move || {
        let _dialog = dialog;
        let (ext, name) = action.output();
        let path = match host.choose(Dialog::CustodyOutput(ext, name), input.language) {
            Ok(p) => p,
            Err(e) => {
                host.custody()?.invalidate()?;
                return Err(e);
            }
        };
        let passwords = if action == Action::N1Payment {
            if !passwords.is_empty() {
                return Err("WALLET_INVALID_INPUT");
            }
            let (count, review) = {
                let session = host.custody()?;
                session.authorized_output(&input.ticket, &input.answer)?;
                (session.n1_key_count(), session.n1_review()?)
            };
            match unlock::passwords(count, &review, input.language) {
                Ok(values) => values,
                Err(error) => {
                    host.custody()?.invalidate()?;
                    return Err(error);
                }
            }
        } else {
            passwords
        };
        let saved = host
            .custody()?
            .execute(&input.ticket, &input.answer, passwords, &path)?;
        if action == Action::N1Payment {
            host.wallet()?.finish_payment();
        }
        Ok(saved)
    })
    .await
}
#[tauri::command]
async fn custody_checkpoint(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<Host>>,
    input: FileOptions,
) -> Result<()> {
    custody_window(&window)?;
    let host = Arc::clone(&state);
    let permit = Permit::take(&host.worker)?;
    let dialog = Permit::take(&host.dialog)?;
    let rev = host.custody()?.revision();
    work(permit, move || {
        let _dialog = dialog;
        let path = host.choose(
            Dialog::CustodyOutput("json", "checkpoint.json"),
            input.language,
        )?;
        let session = host.custody()?;
        if session.revision() != rev {
            return Err("STALE_REQUEST");
        }
        session.save_checkpoint(&path)
    })
    .await
}

pub fn builder(
    picker: impl Fn(Dialog, Language) -> Option<PathBuf> + Send + Sync + 'static,
) -> tauri::Builder<Wry> {
    build(Host::new(picker))
}

/// The separate native test host supplies a temporary application directory.
pub fn builder_with_address_book(
    picker: impl Fn(Dialog, Language) -> Option<PathBuf> + Send + Sync + 'static,
    dir: PathBuf,
) -> tauri::Builder<Wry> {
    let mut host = Host::new(picker);
    host.address_directory = Some(dir);
    build(host)
}
fn build(host: Host) -> tauri::Builder<Wry> {
    tauri::Builder::default()
        .manage(Arc::new(host))
        .on_window_event(|window, event| {
            if window.label() == "custody"
                && matches!(event, tauri::WindowEvent::Destroyed)
                && let Some(host) = window.try_state::<Arc<Host>>()
                && let Ok(mut session) = host.custody()
            {
                let _ = session.reset();
            }
        })
        .invoke_handler(tauri::generate_handler![
            wallet_book_list,
            wallet_book_save,
            wallet_book_remove,
            wallet_pin,
            wallet_verify,
            wallet_prepare,
            select_input,
            select_checkpoint,
            review_input,
            export_report,
            set_appearance,
            open_custody,
            custody_clear,
            custody_select,
            custody_review,
            custody_execute,
            custody_checkpoint
        ])
}

pub fn window<'a, M: tauri::Manager<Wry>>(
    app: &'a M,
    config: &tauri::utils::config::WindowConfig,
) -> tauri::Result<WebviewWindowBuilder<'a, Wry, M>> {
    Ok(WebviewWindowBuilder::from_config(app, config)?
        .on_navigation(|url| {
            matches!(
                (url.scheme(), url.host_str()),
                ("tauri", Some("localhost")) | ("http" | "https", Some("tauri.localhost"))
            ) && url.port().is_none()
        })
        .on_download(|_, _| false)
        .on_permission_request(|_, _| tauri::webview::PermissionResponse::Deny)
        .on_new_window(|_, _| NewWindowResponse::Deny))
}

pub fn run() {
    builder(pick)
        .setup(|app| {
            window(app, &app.config().app.windows[0])?.build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Vault Desktop runtime");
}

#[cfg(test)]
mod tests;
