"""Tests for infrastructure.monitoring.

Each test states the behaviour it proves.  These run without root and without a network, which is
deliberate: metrics and health endpoints are exactly the code that must work when the rest of the
system is broken.
"""

from __future__ import annotations

import json
import socket
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from infrastructure.monitoring import (
    CollectorSet,
    Health,
    JsonlSpanExporter,
    LogAggregator,
    MetricsServer,
    NullExporter,
    Registry,
    Tracer,
    check_database,
    check_disk,
    check_gateway,
    check_profiles,
    collect_audit,
    collect_executions,
    collect_self_uptime,
    collect_workspaces,
    parse_record,
    run_checks,
)
from infrastructure.monitoring.metrics import _fmt_number, _labels


# ---------------------------------------------------------------------------
# metrics format
# ---------------------------------------------------------------------------


def test_registry_renders_prometheus_exposition_format() -> None:
    registry = Registry()
    registry.gauge("self_test_gauge", 42, "A test gauge.", labels={"state": "running"})
    registry.counter("self_test_counter", 7, "A test counter.")
    text = registry.render()

    assert "# HELP self_test_gauge A test gauge." in text
    assert "# TYPE self_test_gauge gauge" in text
    assert 'self_test_gauge{state="running"} 42' in text
    assert "# TYPE self_test_counter counter" in text
    assert "self_test_counter 7" in text
    assert text.endswith("\n")


def test_label_values_cannot_break_the_exposition_format() -> None:
    """A quote or newline in a label would otherwise corrupt the scrape."""
    registry = Registry()
    registry.gauge("self_x", 1, "x", labels={"path": 'a"b\nc\\d'})
    line = [ln for ln in registry.render().splitlines() if ln.startswith("self_x{")][0]
    assert line.count('"') == 2
    assert "\n" not in line


def test_number_formatting_avoids_scientific_notation_for_integers() -> None:
    assert _fmt_number(3.0) == "3"
    assert _fmt_number(3.5) == "3.5"
    assert _fmt_number(float("nan")) == "NaN"
    assert _fmt_number(float("inf")) == "+Inf"
    assert _labels(None) == ""


def test_conflicting_metric_type_is_rejected() -> None:
    """Declaring the same name as both gauge and counter would produce an invalid scrape."""
    registry = Registry()
    registry.gauge("self_dup", 1, "x")
    with pytest.raises(ValueError):
        registry.counter("self_dup", 1, "x")


def test_metric_without_samples_still_declares_help_and_type() -> None:
    registry = Registry()
    registry.metric("self_empty", "gauge", "Empty.")
    text = registry.render()
    assert "# HELP self_empty Empty." in text
    assert "# TYPE self_empty gauge" in text


# ---------------------------------------------------------------------------
# collectors run against a real database
# ---------------------------------------------------------------------------


def test_collectors_read_real_database_state(tmp_path: Path) -> None:
    from infrastructure.storage.sqlite import Database

    database = Database(tmp_path / "self.db")
    database.record_audit("test.event", payload={"a": 1})

    registry = Registry()
    collect_workspaces(registry, database)
    collect_executions(registry, database)
    collect_audit(registry, database)
    collect_self_uptime(registry, 1000.0)
    text = registry.render()

    # An empty install must still expose the metric, with value 0.
    assert "self_workspaces_total 0" in text
    assert "self_executions_total 0" in text
    assert 'self_audit_events_1h{window="1h"} 1' in text
    assert "self_uptime_seconds " in text


def test_audit_metric_excludes_events_outside_the_window(tmp_path: Path) -> None:
    """Regression: a mis-formatted cutoff made the window match every row forever."""
    from infrastructure.storage.sqlite import Database

    database = Database(tmp_path / "self.db")
    database.execute(
        "INSERT INTO audit_events (ts, event, level, workspace, actor, payload) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        ("2000-01-01T00:00:00.000Z", "old.event", "INFO", None, None, "{}"),
    )
    registry = Registry()
    collect_audit(registry, database)
    assert 'self_audit_events_1h{window="1h"} 0' in registry.render()


def test_one_failing_collector_does_not_blank_the_scrape() -> None:
    """A broken collector must degrade one metric, not the whole endpoint."""

    class Broken:
        def query(self, *_a, **_k):
            raise RuntimeError("database is gone")

    registry = Registry()
    collectors = CollectorSet(started_at=0.0)
    collectors.register(lambda r: collect_self_uptime(r, 1000.0))
    collectors.register(lambda r: collect_workspaces(r, Broken()))
    collectors.gather(registry)
    text = registry.render()
    assert "self_uptime_seconds" in text


# ---------------------------------------------------------------------------
# HTTP endpoint
# ---------------------------------------------------------------------------


@pytest.fixture()
def metrics_server():
    registry = Registry()
    collectors = CollectorSet(started_at=1000.0)
    collectors.register(lambda r: collect_self_uptime(r, 1000.0))
    server = MetricsServer("127.0.0.1", 0, registry=registry, collectors=collectors)
    server.start()
    yield server
    server.stop()


def _get(server: MetricsServer, path: str) -> tuple[int, str]:
    host, port = server.address
    try:
        with urllib.request.urlopen(f"http://{host}:{port}{path}", timeout=5) as response:
            return response.status, response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:  # non-2xx still carries a body worth asserting on
        return exc.code, exc.read().decode("utf-8")


def test_metrics_endpoint_serves_prometheus_text(metrics_server: MetricsServer) -> None:
    status, body = _get(metrics_server, "/metrics")
    assert status == 200
    assert "# TYPE self_uptime_seconds gauge" in body


def test_metrics_endpoint_exposes_health_and_liveness(metrics_server: MetricsServer) -> None:
    status, body = _get(metrics_server, "/-/healthy")
    assert (status, body) == (200, "ok\n")

    status, _ = _get(metrics_server, "/unknown")
    assert status == 404


def test_healthz_returns_503_when_a_check_is_failing() -> None:
    def always_failing():
        from infrastructure.monitoring.health import CheckResult

        return CheckResult("boom", Health.FAILING, "nope")

    registry = Registry()
    collectors = CollectorSet(started_at=0.0)
    server = MetricsServer(
        "127.0.0.1", 0, registry=registry, collectors=collectors,
        health_snapshot=lambda: run_checks([always_failing]),
    )
    server.start()
    try:
        status, body = _get(server, "/healthz")
        assert status == 503
        assert json.loads(body)["status"] == "failing"
    finally:
        server.stop()


# ---------------------------------------------------------------------------
# health checks
# ---------------------------------------------------------------------------


def test_database_check_reports_ok_and_count(tmp_path: Path) -> None:
    from infrastructure.storage.sqlite import Database

    result = check_database(Database(tmp_path / "self.db"))
    assert result.status is Health.OK
    assert result.data["workspaces"] == 0


def test_database_check_reports_failure_instead_of_raising() -> None:
    class Broken:
        path = "/nope"

        def query_one(self, *_a, **_k):
            raise RuntimeError("disk gone")

    result = check_database(Broken())
    assert result.status is Health.FAILING
    assert "disk gone" in result.detail


def test_disk_check_degrades_below_threshold(tmp_path: Path) -> None:
    """Free space is huge here, so assert the classification logic directly."""
    result = check_disk([tmp_path], min_free_mb=1)
    assert result.status is Health.OK
    impossible = check_disk([tmp_path], min_free_mb=10**9)
    assert impossible.status is Health.FAILING


def test_gateway_check_detects_a_real_listener_and_a_closed_port() -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        assert check_gateway("127.0.0.1", port).status is Health.OK
    finally:
        listener.close()
    # The port is now closed, so the check must not claim health.
    assert check_gateway("127.0.0.1", port).status is Health.FAILING


def test_profiles_check_counts_real_manifests() -> None:
    result = check_profiles(Path(__file__).resolve().parents[2] / "environments")
    assert result.status is Health.OK
    assert result.data["count"] >= 5


def test_run_checks_reports_worst_status_and_survives_exceptions() -> None:
    from infrastructure.monitoring.health import CheckResult

    def ok():
        return CheckResult("ok", Health.OK)

    def degraded():
        return CheckResult("degraded", Health.DEGRADED)

    def explodes():
        raise RuntimeError("boom")

    report = run_checks([ok, degraded])
    assert report.status is Health.DEGRADED
    assert report.http_status() == 200  # degraded still serves traffic

    with_exception = run_checks([ok, degraded, explodes])
    assert with_exception.status is Health.FAILING
    assert len(with_exception.checks) == 3
    assert with_exception.checks[-1].status is Health.FAILING
    assert "RuntimeError" in with_exception.checks[-1].detail
    assert with_exception.http_status() == 503


# ---------------------------------------------------------------------------
# tracing
# ---------------------------------------------------------------------------


def test_spans_nest_and_share_a_trace_id(tmp_path: Path) -> None:
    path = tmp_path / "spans.jsonl"
    tracer = Tracer(JsonlSpanExporter(path))
    with tracer.span("outer", attributes={"a": 1}) as outer:
        with tracer.span("inner") as inner:
            inner.set_attribute("b", 2)

    spans = [json.loads(line) for line in path.read_text().splitlines()]
    assert [s["name"] for s in spans] == ["inner", "outer"]
    assert spans[0]["parent_span_id"] == spans[1]["span_id"]
    assert spans[0]["trace_id"] == spans[1]["trace_id"]
    assert all(len(s["trace_id"]) == 32 and len(s["span_id"]) == 16 for s in spans)
    assert spans[1]["attributes"] == {"a": 1}


def test_failed_span_is_marked_error_and_the_exception_propagates(tmp_path: Path) -> None:
    path = tmp_path / "spans.jsonl"
    tracer = Tracer(JsonlSpanExporter(path))
    with pytest.raises(ValueError, match="bad input"):
        with tracer.span("work"):
            raise ValueError("bad input")
    span = json.loads(path.read_text().splitlines()[0])
    assert span["status"] == "ERROR"
    assert "bad input" in span["error"]


def test_tracer_with_null_exporter_records_nothing_but_still_times() -> None:
    tracer = Tracer(NullExporter())
    with tracer.span("silent") as span:
        pass
    assert span.status == "OK"
    assert span.end_ns is not None
    assert tracer.current() is None


# ---------------------------------------------------------------------------
# log aggregation
# ---------------------------------------------------------------------------


def test_parse_record_extracts_structured_fields() -> None:
    record = parse_record(
        '{"ts":"2026-01-01T00:00:00Z","level":"warning","logger":"self.x",'
        '"msg":"hi","event":"e","workspace":"ws-1"}',
        "self.log",
    )
    assert record is not None
    assert record.level == "WARNING"
    assert record.event == "e"
    assert record.workspace == "ws-1"


def test_parse_record_ignores_non_json_output() -> None:
    assert parse_record("plain program output", "ex-1.log") is None
    assert parse_record("{not json}", "self.log") is None


def test_aggregator_searches_across_streams_newest_first(tmp_logs: Path) -> None:
    aggregator = LogAggregator(tmp_logs)
    results = aggregator.search()
    assert [r["message"] for r in results] == ["ok", "denied"]
    assert results[0]["ts"] > results[1]["ts"]


def test_aggregator_filters_by_level_event_and_workspace(tmp_logs: Path) -> None:
    aggregator = LogAggregator(tmp_logs)
    assert len(aggregator.search(level="ERROR")) == 1
    assert len(aggregator.search(workspace="ws-abc123")) == 1
    assert len(aggregator.search(query="denied")) == 1
    assert aggregator.search(query="absent") == []


def test_aggregator_can_include_raw_command_output_on_request(tmp_logs: Path) -> None:
    aggregator = LogAggregator(tmp_logs)
    assert aggregator.search(query="sandbox") == []  # raw output is hidden by default
    raw = aggregator.search(query="sandbox", include_raw=True)
    assert len(raw) == 1
    assert raw[0]["level"] == "RAW"


def test_aggregator_summary_counts_per_stream(tmp_logs: Path) -> None:
    summary = LogAggregator(tmp_logs).summary()
    assert summary["total_bytes"] > 0
    assert summary["levels"]["ERROR"] == 1
    names = {stream["name"] for stream in summary["streams"]}
    assert {"self.log", "ex-001.log"} <= names
