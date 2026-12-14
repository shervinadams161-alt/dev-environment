"""The unified API: one HTTP surface over every SELF component.

:func:`build_api` is the only supported way to stand up a server.  It wires the manager, the egress
gateway, browser controller, tracer, log aggregator and health checks in dependency order, so a caller
cannot accidentally start an API whose health endpoint reports on subsystems nobody configured.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..core.config import Settings, get_settings
from ..core.logging import get_logger
from .server import ApiError, Request, Response, Router, SelfApiServer, profiles_dir

log = get_logger("api")


def build_api(
    settings: Settings | None = None,
    *,
    start_gateway: bool = True,
    port: int | None = None,
    bind: str | None = None,
    token: str | None = None,
) -> SelfApiServer:
    """Construct a fully wired :class:`SelfApiServer` (not yet listening).

    The egress gateway is started here because the network namespace of every workspace routes only to
    it: a manager without a listening gateway produces workspaces that look healthy and cannot reach
    anything.
    """
    from ..browser import BrowserController
    from ..monitoring import (
        CollectorSet,
        LogAggregator,
        MetricsServer,
        Registry,
        bootstrap_observability,
        check_browser,
        check_cgroups,
        check_database,
        check_disk,
        check_gateway,
        check_profiles,
        collect_audit,
        collect_cgroups,
        collect_executions,
        collect_self_uptime,
        collect_workspaces,
        run_checks,
    )
    from ..networking.proxy import EgressGateway
    from ..workspace_manager import WorkspaceManager

    import time

    settings = settings or get_settings(reload=True)
    settings.ensure_directories()
    tracer = bootstrap_observability(settings)

    manager = WorkspaceManager(settings)

    gateway = None
    if start_gateway and settings.network.enabled:
        gateway = EgressGateway(
            # Loopback for host-local clients only (S-11): workspaces reach the gateway through
            # their own on-link gateway address, which `ensure_gateway_listener` binds per
            # workspace.  The wildcard bind would publish an open proxy on every host interface.
            bind="127.0.0.1", port=settings.network.proxy_port,
            policy_for=manager.policy_for,
            # Identity by client source IP; the X-Self-Workspace header is advisory (S-3).
            identify=manager.workspace_id_for_client,
        )
        gateway.start()
        manager.attach_gateway(gateway)
        # Workspaces route to their own on-link gateway address; the listener must exist there too.
        manager._proxy_url_for = lambda plan: plan.proxy_url  # noqa: SLF001 - internal wiring

    browser = BrowserController(manager) if settings.browser.enabled else None
    logs = LogAggregator(settings.paths.logs)
    cgroup_root = Path("/sys/fs/cgroup")

    def health():
        checks = [
            lambda: check_database(manager.db),
            lambda: check_disk([settings.paths.workspaces, settings.paths.artifacts]),
            lambda: check_cgroups(cgroup_root),
            lambda: check_profiles(profiles_dir(settings)),
        ]
        if settings.network.enabled:
            # Per-workspace listeners bind each workspace's non-local gateway address; probing the
            # wildcard port proves the gateway process is up. Per-workspace reachability is proven by
            # the network integration tests, which is the honest place for it.
            checks.append(
                lambda: check_gateway("127.0.0.1", settings.network.proxy_port)
            )
        if browser is not None:
            checks.append(lambda: check_browser(browser))
        return run_checks(checks)

    server = SelfApiServer(
        manager=manager,
        settings=settings,
        browser=browser,
        tracer=tracer,
        logs_aggregator=logs,
        health=health,
        bind=bind,
        port=port,
        token=token,
    )
    server.gateway = gateway  # type: ignore[attr-defined]  # owned so the CLI can stop it
    return server


def build_metrics(
    settings: Settings, manager: Any, *, port: int = 9464, bind: str = "0.0.0.0"
) -> Any:
    """Metrics endpoint for the same process (separate port from the API, by design)."""
    from ..monitoring import (
        CollectorSet,
        MetricsServer,
        Registry,
        collect_audit,
        collect_cgroups,
        collect_executions,
        collect_self_uptime,
        collect_workspaces,
    )

    import time

    registry = Registry()
    collectors = CollectorSet(started_at=time.time())
    collectors.register(lambda r: collect_self_uptime(r, time.time()))
    collectors.register(lambda r: collect_workspaces(r, manager.db))
    collectors.register(lambda r: collect_executions(r, manager.db))
    collectors.register(lambda r: collect_audit(r, manager.db))
    collectors.register(lambda r: collect_cgroups(r, Path("/sys/fs/cgroup")))
    return MetricsServer(bind, port, registry=registry, collectors=collectors)


__all__ = ["ApiError", "Request", "Response", "Router", "SelfApiServer", "build_api", "build_metrics"]
