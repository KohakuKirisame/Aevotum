//! The desktop host holds one immutable selected input and its latest diagnostic report.
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub mod native;
mod request_view;
pub mod workspace;
