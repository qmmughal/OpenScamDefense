#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

/// OpenScamDefense Tauri desktop shell entrypoint.
/// Hosts the local Web UI and delegates analysis strictly locally to the Python FastAPI/CLI sidecar.
fn main() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running OpenScamDefense Desktop");
}
