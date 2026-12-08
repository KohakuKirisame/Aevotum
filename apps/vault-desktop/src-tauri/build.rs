fn main() {
    #[cfg(target_os = "macos")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
            tauri_build::AppManifest::new().commands(&[
                "wallet_book_list",
                "wallet_book_save",
                "wallet_book_remove",
                "wallet_pin",
                "wallet_verify",
                "wallet_prepare",
                "select_input",
                "select_checkpoint",
                "review_input",
                "export_report",
                "set_appearance",
                "open_custody",
                "custody_select",
                "custody_review",
                "custody_execute",
                "custody_clear",
                "custody_checkpoint",
            ]),
        ))
        .expect("desktop permissions and assets");
    }
}
