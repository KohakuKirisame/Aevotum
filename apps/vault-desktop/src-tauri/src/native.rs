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

// The native picker is the only source of paths. The renderer receives an opaque selection.
pub fn pick(dialog: Dialog) -> Option<PathBuf> {
    let chooser = rfd::FileDialog::new();
    match dialog {
        Dialog::Input(kind) => chooser
            .set_title("Select a local input")
            .add_filter("Aevotum file", &[kind.extension()])
            .pick_file(),
        Dialog::Checkpoint => chooser
            .set_title("Select an independent checkpoint")
            .add_filter("Checkpoint", &["json"])
            .pick_file(),
        Dialog::Report => chooser
            .set_title("Export VerificationReport v1")
            .add_filter("JSON report", &["json"])
            .set_file_name("verification-report.json")
            .save_file(),
    }
}

struct Host {
    session: Mutex<Workspace>,
    picker: Box<dyn Fn(Dialog) -> Option<PathBuf> + Send + Sync>,
    dialog: Arc<AtomicBool>,
    worker: Arc<AtomicBool>,
}
impl Host {
    fn lock(&self) -> Result<MutexGuard<'_, Workspace>> {
        self.session.lock().map_err(|_| "HOST_FAILURE")
    }
    fn choose(&self, dialog: Dialog) -> Result<PathBuf> {
        (self.picker)(dialog).ok_or("CANCELLED")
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
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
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
}

#[tauri::command]
async fn select_input(state: State<'_, Arc<Host>>, input: Select) -> Result<Selection> {
    let host = Arc::clone(&state);
    let permit = Permit::take(&host.dialog)?;
    let ticket = host.lock()?.begin_selection()?;
    work(permit, move || {
        let path = host.choose(Dialog::Input(input.kind))?;
        let bytes = Workspace::read_selection(input.kind, &path)?;
        host.lock()?.select(ticket, input.kind, &path, bytes)
    })
    .await
}

#[tauri::command]
async fn select_checkpoint(state: State<'_, Arc<Host>>, input: Empty) -> Result<Checkpoint> {
    let _ = input;
    let host = Arc::clone(&state);
    let permit = Permit::take(&host.dialog)?;
    host.lock()?.invalidate()?;
    work(permit, move || {
        Checkpoint::load(&host.choose(Dialog::Checkpoint)?)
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
        let path = host.choose(Dialog::Report)?;
        // Recheck after the dialog; an intervening review may have superseded the report.
        host.lock()?.save(&input.request_id, &path)
    })
    .await
}

pub fn builder(
    picker: impl Fn(Dialog) -> Option<PathBuf> + Send + Sync + 'static,
) -> tauri::Builder<Wry> {
    tauri::Builder::default()
        .manage(Arc::new(Host {
            session: Mutex::default(),
            picker: Box::new(picker),
            dialog: Arc::default(),
            worker: Arc::default(),
        }))
        .invoke_handler(tauri::generate_handler![
            select_input,
            select_checkpoint,
            review_input,
            export_report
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
