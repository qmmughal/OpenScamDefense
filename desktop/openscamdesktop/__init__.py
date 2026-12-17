"""OpenScamDesktop: local-first, privacy-preserving desktop engine, manual clipboard & drag-drop inspector."""

from openscamdefense.desktop.app import OpenScamDesktopApp, SystemTrayState
from openscamdefense.desktop.clipboard import ManualClipboardScanner
from openscamdefense.desktop.drop_inspector import DragDropFileInspector

__all__ = [
    "DragDropFileInspector",
    "ManualClipboardScanner",
    "OpenScamDesktopApp",
    "SystemTrayState",
]
