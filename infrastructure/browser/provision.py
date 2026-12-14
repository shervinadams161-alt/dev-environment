"""Chromium provisioning without apt or the Playwright CDN.

Why this exists
---------------
The audit found two hard blockers for the obvious approach:
``cdn.playwright.dev`` is unreachable (so ``playwright install`` cannot fetch browsers) and ``apt``
cannot install ``chromium``.  ``registry.npmjs.org`` *is* reachable, and the npm package
``@sparticuz/chromium`` ships a headless Chromium build plus the Amazon Linux shared libraries it
needs.  That combination was verified to render a page and produce a PNG during the audit.

What this module does
---------------------
1. ``npm pack``/``npm install`` the two pinned packages into a private node_modules directory.
2. Extract Chromium (and the ``al2023`` library tarball) with the package's own API, which Brotli-
   decompresses the packed binary.
3. Record a SHA-256 manifest so the artefact can be verified later.

Everything lands under ``var/images/browser/`` and is reused across workspaces (read-only from the
workspace's point of view unless a workspace opts into its own copy).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.errors import UnavailableError
from ..core.logging import get_logger

log = get_logger("browser.provision")

#: Pinned versions — verified reachable and working on 2026-12-13.
CHROMIUM_PACKAGE = "@sparticuz/chromium@131.0.1"
PLAYWRIGHT_CORE_PACKAGE = "playwright-core@1.49.1"
#: Shared-library tarball shipped inside the Chromium package (Amazon Linux 2023 build).
CHROMIUM_LIB_ARCHIVE = "al2023.tar.br"


@dataclass(frozen=True, slots=True)
class BrowserInstall:
    """Where the browser machinery lives and whether it is usable."""

    root: Path
    executable: Path | None
    library_dir: Path | None
    playwright_core: Path | None
    manifest: Path | None
    present: bool
    reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "root": str(self.root),
            "executable": str(self.executable) if self.executable else None,
            "library_dir": str(self.library_dir) if self.library_dir else None,
            "playwright_core": str(self.playwright_core) if self.playwright_core else None,
            "manifest": str(self.manifest) if self.manifest else None,
            "present": self.present,
            "reason": self.reason,
        }


def install_root(images_dir: Path) -> Path:
    return images_dir / "browser"


def probe(images_dir: Path) -> BrowserInstall:
    """Report whether Chromium is already provisioned (no installation)."""
    root = install_root(images_dir)
    manifest = root / "manifest.json"
    data: dict[str, Any] = {}
    if manifest.exists():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
    executable = Path(data["executable"]) if data.get("executable") else None
    library_dir = Path(data["library_dir"]) if data.get("library_dir") else None
    playwright = root / "node_modules" / "playwright-core"
    present = bool(
        executable and executable.exists() and playwright.exists()
        and library_dir and library_dir.exists()
    )
    reason = None
    if not present:
        if not manifest.exists():
            reason = "browser not provisioned; run `self browser install`"
        else:
            reason = "provisioned files are missing; re-run `self browser install`"
    return BrowserInstall(
        root=root,
        executable=executable if executable and executable.exists() else None,
        library_dir=library_dir if library_dir and library_dir.exists() else None,
        playwright_core=playwright if playwright.exists() else None,
        manifest=manifest if manifest.exists() else None,
        present=present,
        reason=reason,
    )


def install(images_dir: Path, *, force: bool = False) -> BrowserInstall:
    """Provision Chromium + playwright-core from npm.  Idempotent."""
    root = install_root(images_dir)
    current = probe(images_dir)
    if current.present and not force:
        log.info(
            "browser already provisioned",
            extra={"event": "browser.already_present", "root": str(root)},
        )
        return current

    if not shutil.which("npm") or not shutil.which("node"):
        raise UnavailableError(
            "npm and node are required to provision Chromium from npm",
            evidence="reports/environment-audit.md §3",
        )

    root.mkdir(parents=True, exist_ok=True)
    package_json = root / "package.json"
    if not package_json.exists():
        package_json.write_text(
            json.dumps(
                {
                    "name": "self-browser-runtime",
                    "private": True,
                    "version": "1.0.0",
                    "description": "Pinned headless Chromium + playwright-core for SELF",
                    "dependencies": {
                        "@sparticuz/chromium": CHROMIUM_PACKAGE.split("@")[-1],
                        "playwright-core": PLAYWRIGHT_CORE_PACKAGE.split("@")[-1],
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    log.info("installing browser packages from npm", extra={"event": "browser.npm_install",
                                                            "root": str(root)})
    result = subprocess.run(
        ["npm", "install", "--no-audit", "--no-fund", "--loglevel=error"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    if result.returncode != 0:
        raise UnavailableError(
            "npm install failed while provisioning the browser",
            stderr=result.stderr[-800:],
        )

    executable = _materialise_chromium(root)
    library_dir = _materialise_libraries(root)

    manifest = root / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "chromium_package": CHROMIUM_PACKAGE,
                "playwright_core_package": PLAYWRIGHT_CORE_PACKAGE,
                "executable": str(executable) if executable else None,
                "library_dir": str(library_dir) if library_dir else None,
                "sha256": _hash_file(executable) if executable else None,
                "installed_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ",
                                                           __import__("time").gmtime()),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    log.info(
        "browser provisioned",
        extra={"event": "browser.provisioned", "executable": str(executable),
               "libraries": str(library_dir)},
    )
    return probe(images_dir)


def _materialise_chromium(root: Path) -> Path | None:
    """Extract the Chromium binary using the package's own API."""
    script = (
        "const c = require('@sparticuz/chromium');"
        "c.executablePath().then(p => process.stdout.write(p)).catch(e => {"
        "process.stderr.write(String(e)); process.exit(1);});"
    )
    result = subprocess.run(
        ["node", "-e", script], cwd=root, capture_output=True, text=True, timeout=600,
        check=False,
    )
    if result.returncode != 0:
        log.warning(
            "chromium extraction failed",
            extra={"event": "browser.chromium_extract_failed", "stderr": result.stderr[-400:]},
        )
        return None
    candidate = Path(result.stdout.strip())
    if not candidate.exists():
        return None
    # Move the extracted binary into the install root so it survives /tmp cleanup.
    target = root / "bin" / "chromium"
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        shutil.copyfile(candidate, target)
        os.chmod(target, 0o755)
        return target
    except OSError:  # pragma: no cover
        return candidate


def _materialise_libraries(root: Path) -> Path | None:
    """Extract the Amazon Linux shared libraries Chromium links against."""
    archive = root / "node_modules" / "@sparticuz" / "chromium" / "bin" / CHROMIUM_LIB_ARCHIVE
    if not archive.exists():
        log.warning(
            "chromium library archive missing",
            extra={"event": "browser.libraries_missing", "archive": str(archive)},
        )
        return None
    target = root / "libs"
    marker = target / ".extracted"
    if marker.exists():
        return target
    target.mkdir(parents=True, exist_ok=True)
    script = (
        "const fs=require('fs'),zlib=require('zlib'),cp=require('child_process');"
        f"const tar='{target / 'libs.tar'}';"
        "fs.createReadStream(process.argv[1]).pipe(zlib.createBrotliDecompress())"
        ".pipe(fs.createWriteStream(tar)).on('finish',()=>{"
        f"cp.execFileSync('tar',['-xf',tar,'-C','{target}'],{{stdio:'inherit'}});"
        "fs.unlinkSync(tar);console.log('ok');});"
    )
    result = subprocess.run(
        ["node", "-e", script, str(archive)], capture_output=True, text=True, timeout=300,
        check=False,
    )
    if result.returncode != 0:
        log.warning(
            "chromium library extraction failed",
            extra={"event": "browser.libraries_extract_failed", "stderr": result.stderr[-400:]},
        )
        return None
    marker.write_text("ok\n", encoding="utf-8")
    return target


def library_path(install: BrowserInstall) -> str:
    """``LD_LIBRARY_PATH`` value for running this Chromium."""
    if install.library_dir is None:
        return ""
    parts = [
        install.library_dir / "lib",
        install.library_dir / "usr" / "lib",
        install.library_dir / "usr" / "lib64",
        install.library_dir / "lib64",
    ]
    return ":".join(str(p) for p in parts if p.exists())


def _hash_file(path: Path, *, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(chunk), b""):
            digest.update(block)
    return digest.hexdigest()


__all__ = [
    "BrowserInstall",
    "install",
    "probe",
    "install_root",
    "library_path",
    "CHROMIUM_PACKAGE",
    "PLAYWRIGHT_CORE_PACKAGE",
]
