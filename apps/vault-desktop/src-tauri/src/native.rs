use crate::workspace::{Checkpoint, Kind, Result, Review, Selection, Workspace};
use serde::Deserialize;
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};
use tauri::{State, WebviewWindowBuilder, Wry, webview::NewWindowResponse};

#[derive(Clone, Copy, Debug)]
pub enum Dialog {
    Input(Kind),
    Checkpoint,
    Report,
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
    session: Mutex<Workspace>,
    picker: Box<dyn Fn(Dialog, Language) -> Option<PathBuf> + Send + Sync>,
    dialog: Arc<AtomicBool>,
    worker: Arc<AtomicBool>,
}
impl Host {
    fn new(picker: impl Fn(Dialog, Language) -> Option<PathBuf> + Send + Sync + 'static) -> Self {
        Self {
            session: Mutex::default(),
            picker: Box::new(picker),
            dialog: Arc::default(),
            worker: Arc::default(),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, Workspace>> {
        self.session.lock().map_err(|_| "HOST_FAILURE")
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

pub fn builder(
    picker: impl Fn(Dialog, Language) -> Option<PathBuf> + Send + Sync + 'static,
) -> tauri::Builder<Wry> {
    tauri::Builder::default()
        .manage(Arc::new(Host::new(picker)))
        .invoke_handler(tauri::generate_handler![
            select_input,
            select_checkpoint,
            review_input,
            export_report,
            set_appearance
        ])
}

pub fn window<'a>(
    app: &'a tauri::App,
    config: &tauri::utils::config::WindowConfig,
) -> tauri::Result<WebviewWindowBuilder<'a, Wry, tauri::App>> {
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
