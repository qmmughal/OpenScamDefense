# OpenScamDefense Desktop (`desktop/`)

Lightweight cross-platform desktop architecture for **Windows, Linux, and macOS** built around a **Tauri v2** shell (`src-tauri/`) and the offline Python detection engine (`openscamdesktop/`).

## Features
- **Manual / Explicit Opt-In Clipboard Analysis** (`openscamdesktop/clipboard.py`): Never monitors clipboard silently without explicit user action or opt-in.
- **Drag-and-Drop File Inspector** (`openscamdesktop/drop_inspector.py`): Offline inspection of `.pdf`, `.docx`, `.xlsx`, `.eml`, `.png`, `.jpg`, `.wav`, and `.txt` files.
- **Encrypted History & Offline Intel Sync** (`openscamdesktop/app.py`): Fernet-encrypted `SQLiteAnalysisStore` and Ed25519-verified `LocalIntelDB` bundle updates.

## Build Prerequisites & Host Blockers
- Native installer bundling (`.msi`, `.dmg`, `.AppImage`) via `cargo tauri build` requires **Rust & Cargo** (`rustc`, `cargo`) + Windows WebView2 / platform GTK/WebKitGTK headers, which are not preinstalled on this workstation.
- The Python backend core (`openscamdefense.desktop`) runs cleanly with zero native Rust dependency and is tested via Python `unittest`.
