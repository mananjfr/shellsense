"""Comprehensive parameter & edge-case tests across all ShellSense 2.0 modules."""

import asyncio
from pathlib import Path

from core.behavior_engine import BehaviorEngine
from core.html_exporter import HTMLExporter
from core.keystroke_dynamics import KeystrokeDynamicsAnalyzer
from core.network_correlator import NetworkCorrelator
from core.pipeline import ShellSensePipeline
from core.redactor import REDACTED_TOKEN, SecretRedactor
from core.risk_engine import RiskEngine
from core.storage import DEFAULT_CONFIG, LocalStorage
from tui.app import ShellSenseApp


def test_redactor_edge_cases():
    redactor = SecretRedactor(entropy_threshold=4.2)
    assert redactor.redact_command(None).redacted_command == ""
    assert redactor.redact_command("").has_leak is False

    res = redactor.redact_command('login --password "my secret pass" --token=tok123')
    assert res.has_leak is True
    assert "my secret pass" not in res.redacted_command
    assert "tok123" not in res.redacted_command
    assert REDACTED_TOKEN in res.redacted_command


def test_network_correlator_invalid_ports_and_ipv6():
    correlator = NetworkCorrelator()
    res_bad_port = correlator.analyze(
        "curl http://example.com:99999/test",
        pid=-5,
        resolve=False,
        live_probe=False,
    )
    assert res_bad_port.is_network_command is True
    assert res_bad_port.connections[0].port == 80

    res_v6 = correlator.analyze(
        "curl http://[::1]:8080/health",
        pid=None,
        resolve=False,
        live_probe=False,
    )
    assert res_v6.connections[0].ip == "::1"
    assert res_v6.connections[0].port == 8080


def test_keystroke_dynamics_malformed_and_boundary_inputs():
    analyzer = KeystrokeDynamicsAnalyzer()
    assert analyzer.analyze_from_timestamps(timestamps_ms=[]).has_data is False
    assert analyzer.analyze_from_timestamps(timestamps_ms=[1000.0]).has_data is False
    assert analyzer.analyze_from_timestamps(timestamps_ms=[float("nan"), "bad"]).has_data is False

    same_ts = analyzer.analyze_from_timestamps(timestamps_ms=[500.0, 500.0], backspace_count=10)
    assert same_ts.has_data is True
    assert same_ts.duration_ms == 1.0
    assert same_ts.correction_rate_pct == 100.0

    bad_summary = analyzer.analyze_from_timestamps(summary_stats={"total_keys": 0, "duration_ms": -1})
    assert bad_summary.has_data is False


def test_pipeline_and_storage_malformed_inputs(tmp_path: Path):
    storage = LocalStorage(base_dir=tmp_path)
    storage.config_path.write_text(
        '{"alert_threshold": "bad", "entropy_threshold": null, "sudo_spike_threshold": -1}',
        encoding="utf-8",
    )
    cfg = storage.load_config()
    assert cfg["alert_threshold"] == DEFAULT_CONFIG["alert_threshold"]
    assert cfg["entropy_threshold"] == DEFAULT_CONFIG["entropy_threshold"]

    storage.profile_path.write_text('{"total_commands": "oops", "command_counts": {"ls": "bad"}}', encoding="utf-8")
    beh = BehaviorEngine(storage=storage, sudo_spike_threshold=0)
    assert beh.sudo_spike_threshold == 1
    assert beh.profile["total_commands"] == 0

    pipeline = ShellSensePipeline(storage=storage, live_probe=False, resolve_dns=False)
    ev = pipeline.process_event(
        {
            "command": None,
            "pid": True,
            "exit_code": True,
            "epoch": "not_a_float",
            "cwd": None,
            "env": None,
            "backspace_count": "bad",
            "keystroke_timestamps_ms": "bad",
        }
    )
    assert ev["pid"] is None
    assert ev["exit_code"] == 0
    assert ev["command"] == ""
    assert ev["scores"]["overall_risk"] == 0


def test_risk_engine_separate_rm_flags():
    engine = RiskEngine()
    res = engine.analyze("sudo rm -r -f /etc")
    assert res.uses_sudo is True
    assert res.score >= 75
    assert any("destructive recursive deletion" in f.label for f in res.factors)


def test_html_exporter_empty_and_null_nested_fields(tmp_path: Path):
    storage = LocalStorage(base_dir=tmp_path)
    exporter = HTMLExporter(storage=storage)

    empty_path = exporter.export_report(events=[], report_date="2026-12-02")
    assert empty_path.exists()

    null_events = [
        {
            "timestamp": "2026-12-02T00:00:00Z",
            "command": "ls",
            "scores": None,
            "redaction": None,
            "network_analysis": None,
            "env_analysis": None,
            "factors": None,
        }
    ]
    html_str = exporter.render_html(null_events, "2026-12-02")
    assert "<!DOCTYPE html>" in html_str


def test_tui_settings_validation_rejects_out_of_range(tmp_path: Path):
    async def _run():
        storage = LocalStorage(base_dir=tmp_path)
        app = ShellSenseApp(storage=storage, start_in_demo=False, poll_interval=10.0)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.press("7")
            await pilot.pause()
            app.query_one("#in-alert-thresh").value = "999"
            await pilot.click("#btn-save-cfg", offset=(5, 1))
            await pilot.pause(0.4)
            assert storage.load_config()["alert_threshold"] == DEFAULT_CONFIG["alert_threshold"]

            app.query_one("#in-alert-thresh").value = "55"
            await pilot.click("#btn-save-cfg", offset=(5, 1))
            await pilot.pause()
            assert storage.load_config()["alert_threshold"] == 55

    asyncio.run(_run())
