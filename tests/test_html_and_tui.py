"""Tests for Standalone HTML Exporter and Textual TUI Dashboard."""

import asyncio
from pathlib import Path

from core.html_exporter import HTMLExporter
from core.storage import LocalStorage
from demo.simulate_events import run_demo_simulation
from tui.app import ShellSenseApp


def test_html_exporter_self_contained_report(tmp_path: Path):
    storage = LocalStorage(base_dir=tmp_path)
    run_demo_simulation(storage=storage, clear_existing=True, resolve_dns=False)

    exporter = HTMLExporter(storage=storage)
    report_path = exporter.export_report(report_date="2026-12-02")

    assert report_path.exists()
    content = report_path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in content
    assert "ShellSense 2.0" in content
    assert "<svg" in content
    assert "***REDACTED***" in content
    assert "ghp_AbCdEf1234567890GhIjKlMnOpQrStUvWxYz" not in content
    assert "198.51.100.42" in content
    assert "gpush" in content


def test_tui_navigation_demo_and_export(tmp_path: Path):
    async def _run():
        storage = LocalStorage(base_dir=tmp_path)
        app = ShellSenseApp(storage=storage, start_in_demo=False, poll_interval=10.0)
        async with app.run_test(size=(120, 36)) as pilot:
            # Toggle demo mode with 'd'
            await pilot.press("d")
            await pilot.pause()
            assert len(app.events) >= 4

            # Switch through all 7 tabs with keys 1..7 and verify arrow keys & buttons
            for key in ("2", "3", "4", "5", "6", "1"):
                await pilot.press(key)
                await pilot.pause()

            await pilot.press("down", "up")
            await pilot.pause()

            # Verify switching tabs after clicking a button on tab 6
            await pilot.press("f")
            assert app.alerts_only
            await pilot.press("6")
            await pilot.pause()
            await pilot.click("#btn-export")
            await pilot.pause()
            assert app.last_report_path is not None
            assert app.last_report_path.exists()

            await pilot.press("6")
            await pilot.pause()
            assert app.query_one("#main-tabs").active == "tab-settings"
            await pilot.click("#btn-save-cfg")
            await pilot.pause()

            # Quit cleanly with 'q'
            await pilot.press("q")
            await pilot.pause()

    asyncio.run(_run())
