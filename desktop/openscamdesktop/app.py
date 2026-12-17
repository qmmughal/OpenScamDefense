"""OpenScamDesktop orchestrator binding tray status, offline intel updates, encrypted store, clipboard & drop."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel

from openscamdefense.core.models import AnalysisResult
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.core.storage import SQLiteAnalysisStore
from openscamdefense.desktop.clipboard import ManualClipboardScanner
from openscamdefense.desktop.drop_inspector import DragDropFileInspector
from openscamdefense.intelligence import LocalIntelDB, SignedIntelBundle, TrustedKeyring, import_signed_bundle
from openscamdefense.providers.registry import ModelRegistry


class SystemTrayState(BaseModel):
    """Non-intrusive system tray status snapshot exposed to the Tauri/desktop shell."""

    offline_ready: bool = True
    silent_monitoring_enabled: bool = False
    active_intel_indicators: int = 0
    encrypted_history_enabled: bool = True
    cached_models_count: int = 0


class OpenScamDesktopApp:
    """High-level local desktop application controller."""

    def __init__(
        self,
        data_dir: Path,
        storage_encryption_key: Optional[str] = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.store = SQLiteAnalysisStore(
            db_path=self.data_dir / "desktop_history.db",
            encryption_key=storage_encryption_key,
        )
        self.intel_db = LocalIntelDB(db_path=self.data_dir / "desktop_intel.db")
        self.keyring = TrustedKeyring()
        self.pipeline = DetectionPipeline(store=self.store, intel_db=self.intel_db)
        self.clipboard = ManualClipboardScanner(pipeline=self.pipeline)
        self.drop_inspector = DragDropFileInspector(pipeline=self.pipeline)
        self.model_registry = ModelRegistry()

    def scan_url(self, url: str, save_to_history: bool = False) -> AnalysisResult:
        return self.pipeline.analyze_url(url, save_to_history=save_to_history)

    def scan_conversation(self, transcript: str, save_to_history: bool = False):
        return self.pipeline.analyze_conversation(transcript, save_to_history=save_to_history)

    def scan_clipboard(self, clipboard_text: str, *, user_triggered: bool = True, save_to_history: bool = False) -> AnalysisResult:
        return self.clipboard.scan_clipboard(
            clipboard_text,
            user_triggered=user_triggered,
            save_to_history=save_to_history,
        )

    def inspect_dropped_file(self, file_path: Path, save_to_history: bool = False) -> Any:
        return self.drop_inspector.inspect_file(file_path, save_to_history=save_to_history)

    def apply_signed_intel_bundle(self, bundle: SignedIntelBundle) -> int:
        return import_signed_bundle(db=self.intel_db, bundle=bundle, keyring=self.keyring)

    def tray_status(self) -> SystemTrayState:
        return SystemTrayState(
            offline_ready=True,
            silent_monitoring_enabled=self.clipboard.clipboard_opt_in,
            active_intel_indicators=len(self.intel_db.list_indicators()),
            encrypted_history_enabled=bool(self.store.encryptor.enabled),
            cached_models_count=len(self.model_registry.list_models()),
        )
