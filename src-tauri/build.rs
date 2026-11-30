const COMMANDS: &[&str] = &[
    "get_overview",
    "get_scopes",
    "start_scan",
    "get_scan_status",
    "cancel_scan",
    "prepare_plan",
    "prepare_restore",
    "prepare_purge",
    "confirm_plan",
    "execute_plan",
    "stop_execution",
    "list_vault",
    "list_history",
    "get_pending",
    "list_protections",
    "protect_item",
    "remove_protection",
    "cancel_pending",
    "recheck_pending",
    "get_homebrew_preview",
    "inspect_storage",
    "cancel_inspection",
    "generate_summary",
    "export_summary",
    "get_settings",
    "update_preferences",
    "save_provider",
    "remove_provider",
    "test_provider",
    "request_ai_advice",
    "show_main",
    "hide_tray",
    "open_privacy_settings",
];

fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("failed to build desktop application");
}
