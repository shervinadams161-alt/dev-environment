"""Browser automation through the workspace sandbox.

The browser is **never** launched by the control plane.  It runs inside the workspace's namespace
sandbox, with the same filesystem/network/resource limits as any other command, and its network access
goes through the egress gateway.  That is the difference between "a screenshot tool" and "an isolated
browser automation environment".

Flow for ``capture(workspace, url)``:

1. Copy the provisioned browser runtime into the workspace's project tree (``.self/browser``) so it is
   visible inside the sandbox.
2. Write the driver script and a job description into the project tree.
3. Execute ``node .self/browser-bin/driver.mjs …`` inside the sandbox.
4. Parse the JSON result, copy the screenshot into ``var/artifacts/screenshots`` (and the project),
   and record an audit entry.

Files produced by the browser are addressed by content hash so identical screenshots deduplicate.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.errors import NotFoundError, UnavailableError, ValidationError
from ..core.logging import get_logger
from .provision import BrowserInstall, install_root, library_path, probe

log = get_logger("browser.driver")

DRIVER_SOURCE = Path(__file__).with_name("driver.mjs")
MODE_SCREENSHOT = "screenshot"
MODE_HTML = "html"
MODE_CONSOLE = "console"
MODE_EVAL = "eval"
VALID_MODES = {MODE_SCREENSHOT, MODE_HTML, MODE_CONSOLE, MODE_EVAL}

#: Where the runtime is mounted inside the workspace.
INSIDE_ROOT = "/workspace/.self/browser"


@dataclass(frozen=True, slots=True)
class BrowserResult:
    ok: bool
    mode: str
    url: str
    title: str = ""
    screenshot: str | None = None
    html: str | None = None
    console: list[dict[str, Any]] | None = None
    page_errors: list[str] | None = None
    failed_requests: list[dict[str, Any]] | None = None
    load_ms: int = 0
    error: str | None = None
    exec_id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "mode": self.mode,
            "url": self.url,
            "title": self.title,
            "screenshot": self.screenshot,
            "html": self.html,
            "console_count": len(self.console or []),
            "page_errors": self.page_errors or [],
            "failed_requests": self.failed_requests or [],
            "load_ms": self.load_ms,
            "error": self.error,
            "exec_id": self.exec_id,
        }


class BrowserController:
    """Runs browser jobs inside workspaces."""

    def __init__(self, manager: Any) -> None:
        self.manager = manager
        self.settings = manager.settings

    # -- availability -------------------------------------------------------
    def status(self) -> dict[str, Any]:
        install = probe(self.settings.paths.images)
        return {
            "provisioned": install.present,
            "reason": install.reason,
            "executable": str(install.executable) if install.executable else None,
            "playwright_core": str(install.playwright_core) if install.playwright_core else None,
        }

    def ensure_installed(self, *, force: bool = False) -> BrowserInstall:
        from .provision import install

        install_ = probe(self.settings.paths.images)
        if install_.present and not force:
            return install_
        return install(self.settings.paths.images, force=force)

    # -- workspace preparation ---------------------------------------------
    def _stage_runtime(self, workspace_id: str) -> Path:
        """Copy the provisioned runtime into the workspace project tree."""
        install = self.ensure_installed()
        if not install.present or install.executable is None:
            raise UnavailableError(
                "browser runtime is not available", reason=install.reason
            )
        handle = self.manager.handle(self.manager.get(workspace_id))
        # The project tree belongs to the sandbox uid; take it back while staging, then hand it over.
        handle.preparer.claim_project(os.getuid(), os.getgid())
        target = handle.layout.project / ".self" / "browser"
        # Copy once; the runtime is ~200 MB, so a marker avoids repeated copies.
        marker = target / ".staged"
        source_root = install_root(self.settings.paths.images)
        if not marker.exists():
            if target.exists():
                shutil.rmtree(target, ignore_errors=True)
            target.mkdir(parents=True, exist_ok=True)
            for name in ("node_modules", "bin", "libs"):
                src = source_root / name
                if not src.exists():
                    continue
                shutil.copytree(src, target / name, symlinks=True)
            (target / ".staged").write_text("ok\n", encoding="utf-8")
            log.info(
                "browser runtime staged into workspace",
                extra={"event": "browser.staged", "workspace": workspace_id,
                       "path": str(target)},
            )
        driver = target / "driver.mjs"
        shutil.copyfile(DRIVER_SOURCE, driver)
        handle.preparer.finalise()
        return target

    def _node_argv(self, workspace_id: str, *args: str) -> list[str]:
        return ["node", f"{INSIDE_ROOT}/driver.mjs", *args]

    # -- main entry point ---------------------------------------------------
    def run(
        self,
        workspace_id: str,
        url: str,
        *,
        mode: str = MODE_SCREENSHOT,
        viewport: str | None = None,
        full_page: bool = False,
        timeout_s: float | None = None,
        eval_script: str | None = None,
        trust_intercepted_tls: bool | None = None,
    ) -> BrowserResult:
        if mode not in VALID_MODES:
            raise ValidationError(f"invalid browser mode {mode!r}", allowed=sorted(VALID_MODES))
        if not url or len(url) > 4096:
            raise ValidationError("invalid url")
        if mode == MODE_EVAL and not eval_script:
            raise ValidationError("mode 'eval' requires a script")

        workspace = self.manager.get(workspace_id)
        if workspace.state.value == "removed":
            raise NotFoundError("workspace has been removed", workspace=workspace_id)
        self._stage_runtime(workspace_id)

        handle = self.manager.handle(workspace)
        output_dir = handle.layout.project / "artifacts"
        handle.preparer.claim_project(os.getuid(), os.getgid())
        output_dir.mkdir(parents=True, exist_ok=True)
        (handle.layout.project / ".self" / "home").mkdir(parents=True, exist_ok=True)
        (handle.layout.project / ".self" / "tmp").mkdir(parents=True, exist_ok=True)
        handle.preparer.finalise()

        viewport = viewport or self.settings.browser.viewport
        timeout_s = self.settings.browser.timeout_s if timeout_s is None else timeout_s

        extra = [eval_script] if eval_script else []
        argv = self._node_argv(workspace_id, mode, url, "/workspace/artifacts", *extra)
        env = {
            "SELF_BROWSER_ROOT": INSIDE_ROOT,
            "SELF_VIEWPORT": viewport,
            "SELF_TIMEOUT_MS": str(int(min(timeout_s, 300) * 1000)),
            "SELF_FULL_PAGE": "1" if full_page else "0",
            "LD_LIBRARY_PATH": ":".join(
                f"{INSIDE_ROOT}/libs/{part}" for part in ("lib", "usr/lib", "usr/lib64", "lib64")
            ),
            "HOME": "/workspace/.self/home",
            "SELF_TMP_DIR": "/workspace/.self/tmp",
        }
        # TLS: verification stays on unless the operator explicitly accepts the provider's
        # intercepting proxy CA (config: browser.trust_intercepted_tls).
        insecure = (
            self.settings.browser.trust_intercepted_tls
            if trust_intercepted_tls is None else trust_intercepted_tls
        )
        if insecure:
            env["SELF_TLS_INSECURE"] = "1"
            log.warning(
                "browser TLS verification relaxed for provider interception",
                extra={"event": "browser.tls_relaxed", "workspace": workspace_id},
            )
        result = self.manager.execute(
            workspace_id, argv, timeout_s=timeout_s, env=env, cwd="/workspace"
        )
        payload = _last_json_line(result.stdout)
        if payload is None:
            return BrowserResult(
                ok=False, mode=mode, url=url, exec_id=result.exec_id,
                error=(result.stderr or result.stdout or "browser produced no output")[-500:],
            )

        if not payload.get("ok", False):
            return BrowserResult(
                ok=False, mode=mode, url=url, exec_id=result.exec_id,
                error=str(payload.get("error", "unknown browser error"))[:500],
            )

        screenshot = payload.get("screenshot")
        if screenshot:
            archived = self._archive_screenshot(
                workspace_id, self._host_path(workspace_id, str(screenshot))
            )
            payload["screenshot"] = archived or screenshot
        html = payload.get("html")
        if html:
            payload["html"] = (
                self._archive_artifact(workspace_id, self._host_path(workspace_id, str(html)), "html")
                or html
            )

        return BrowserResult(
            ok=True,
            mode=mode,
            url=payload.get("url", url),
            title=payload.get("title", ""),
            screenshot=payload.get("screenshot"),
            html=payload.get("html"),
            console=payload.get("console") or [],
            page_errors=payload.get("page_errors") or [],
            failed_requests=payload.get("failed_requests") or [],
            load_ms=int(payload.get("load_ms") or 0),
            error=payload.get("navigation_error"),
            exec_id=result.exec_id,
        )

    # -- artifacts ----------------------------------------------------------
    def _host_path(self, workspace_id: str, inside: str) -> Path:
        """Translate an in-sandbox path (``/workspace/...``) to its host location.

        The browser reports paths as the sandbox sees them; on the host the same tree lives under
        ``var/workspaces/<id>/project``.  Without this mapping archiving silently no-ops because the
        sandbox path does not exist on the host.
        """
        prefix = "/workspace"
        relative = inside[len(prefix):].lstrip("/") if inside.startswith(prefix) else inside.lstrip("/")
        handle = self.manager.handle(self.manager.get(workspace_id))
        return handle.layout.project / relative

    def _archive_screenshot(self, workspace_id: str, path: Path) -> str | None:
        return self._archive_artifact(workspace_id, path, "screenshot")

    def _archive_artifact(self, workspace_id: str, path: Path, kind: str) -> str | None:
        if not path.exists():
            return None
        try:
            timestamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            target_dir = self.settings.paths.artifacts / "screenshots" if kind == "screenshot" \
                else self.settings.paths.artifacts / "pages"
            target_dir.mkdir(parents=True, exist_ok=True)
            target = target_dir / f"{workspace_id}-{timestamp}-{path.name}"
            shutil.copyfile(path, target)
            self.manager.db.record_audit(
                "browser.artifact",
                workspace=workspace_id,
                payload={"kind": kind, "path": str(target), "bytes": target.stat().st_size},
            )
            return str(target)
        except OSError as exc:  # pragma: no cover - disk issues
            log.warning(
                "could not archive browser artifact",
                extra={"event": "browser.archive_failed", "error": str(exc)},
            )
            return None


def _last_json_line(text: str) -> dict[str, Any] | None:
    for line in reversed(text.strip().splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


__all__ = ["BrowserController", "BrowserResult", "MODE_SCREENSHOT", "VALID_MODES"]
