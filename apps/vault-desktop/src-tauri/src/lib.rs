//! The desktop host holds one immutable selected input and its latest diagnostic report.
pub mod address_book;
pub mod custody;
#[cfg(any(
    test,
    feature = "windows-service-probe",
    target_os = "macos",
    target_os = "windows"
))]
mod dialogs;
#[cfg(target_os = "macos")]
pub mod native;
mod request_view;
mod review_copy;
#[cfg(any(target_os = "macos", target_os = "windows"))]
#[path = "native/unlock.rs"]
mod unlock;
pub mod wallet;
#[cfg(any(
    test,
    feature = "windows-service-probe",
    target_os = "macos",
    target_os = "windows"
))]
pub mod windows_service;
pub mod workspace;
