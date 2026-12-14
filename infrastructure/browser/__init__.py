"""Browser automation: Chromium provisioning (npm) and sandboxed capture."""

from .driver import BrowserController, BrowserResult, MODE_CONSOLE, MODE_HTML, MODE_SCREENSHOT
from .provision import BrowserInstall, install, install_root, library_path, probe

__all__ = [
    "BrowserController",
    "BrowserResult",
    "BrowserInstall",
    "install",
    "probe",
    "install_root",
    "library_path",
    "MODE_SCREENSHOT",
    "MODE_HTML",
    "MODE_CONSOLE",
]
