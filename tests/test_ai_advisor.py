"""Tests for Local AI Security Advisor (Ollama, OpenAI-local, Built-in, CLI, TUI, HTML)."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

import shellsense as cli
from core.ai_advisor import LocalAIAdvisor, is_local_endpoint, quick_tip_for_event
from core.html_exporter import HTMLExporter
from core.storage import LocalStorage
from demo.simulate_events import run_demo_simulation
from tui.app import ShellSenseApp


def test_local_endpoint_enforcement(tmp_path: Path):
    assert is_local_endpoint("http://127.0.0.1:11434") is True
    assert is_local_endpoint("http://localhost:8080") is True
    assert is_local_endpoint("http://[::1]:1234") is True
    assert is_local_endpoint("https://api.openai.com/v1") is False
    assert is_local_endpoint("http://192.168.1.50:11434") is False
    assert is_local_endpoint("file:///etc/passwd") is False

    storage = LocalStorage(base_dir=tmp_path)
    advisor = LocalAIAdvisor(
        storage=storage,
        config={"ai_backend": "ollama", "ai_endpoint": "https://evil.example.com", "ai_auto_start": False},
    )
    status = advisor.detect_status(auto_start=False)
    assert status.active_backend == "builtin"
    assert status.generative_llm_available is False
    assert "Blocked non-local endpoint" in status.message


def test_builtin_full_session_and_event_analysis(tmp_path: Path):
    storage = LocalStorage(base_dir=tmp_path)
    storage.save_config({"ai_backend": "builtin", "ai_auto_start": False})
    events = run_demo_simulation(storage=storage, clear_existing=True, resolve_dns=False)

    advisor = LocalAIAdvisor(storage=storage)
    digest = advisor.build_full_context_digest(events=events)
    assert digest["summary"]["total_events"] == len(events)
    assert digest["summary"]["secret_leaks_count"] >= 1
    assert len(digest["env_diffs"]) >= 2
    assert len(digest["network_connections"]) >= 1
    assert len(digest["history_workflows"]["workflow_suggestions"]) >= 1
    assert "ghp_AbCdEf1234567890GhIjKlMnOpQrStUvWxYz" not in json.dumps(digest)

    insight = advisor.analyze_session(events=events)
    assert insight.backend_used == "builtin"
    assert "CRITICAL" in insight.summary
    assert any("Exfiltration" in c for c in insight.attack_chains)
    assert any("Paste-Burst" in c for c in insight.attack_chains)
    assert any("[Secrets]" in t for t in insight.tips_and_guide)
    assert any("[Env Injection]" in t for t in insight.tips_and_guide)

    nc_event = next(e for e in events if "198.51.100.42" in e.get("command", ""))
    ev_insight = advisor.explain_event(nc_event, all_events=events)
    assert "198.51.100.42" in ev_insight.summary
    assert len(ev_insight.tips_and_guide) >= 1
    assert "ss -tunap" in quick_tip_for_event(nc_event)


def test_mocked_local_ollama_and_openai_backends(tmp_path: Path):
    captured_requests: List[Dict[str, Any]] = []

    class MockLLMHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/api/tags":
                body = json.dumps({"models": [{"name": "qwen2.5:1.5b"}]}).encode("utf-8")
            elif self.path == "/v1/models":
                body = json.dumps({"data": [{"id": "local-gguf-model"}]}).encode("utf-8")
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            captured_requests.append({"path": self.path, "body": json.loads(raw)})
            if self.path == "/api/chat":
                resp = {"message": {"role": "assistant", "content": "OLLAMA_ANALYSIS: Rotate leaked token and inspect ss -tunap."}}
            elif self.path == "/v1/chat/completions":
                resp = {"choices": [{"message": {"content": "OPENAI_LOCAL_ANALYSIS: Clear LD_PRELOAD immediately."}}]}
            else:
                self.send_response(404)
                self.end_headers()
                return
            body = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), MockLLMHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        storage = LocalStorage(base_dir=tmp_path)
        events = run_demo_simulation(storage=storage, clear_existing=True, resolve_dns=False)

        # 1) Ollama backend
        ollama_advisor = LocalAIAdvisor(
            storage=storage,
            config={
                "ai_backend": "ollama",
                "ai_endpoint": f"http://127.0.0.1:{port}",
                "ai_model": "auto",
                "ai_auto_start": False,
            },
        )
        st_ol = ollama_advisor.detect_status(auto_start=False)
        assert st_ol.active_backend == "ollama"
        assert st_ol.selected_model == "qwen2.5:1.5b"

        res_ol = ollama_advisor.analyze_session(events=events)
        assert res_ol.backend_used == "ollama"
        assert "OLLAMA_ANALYSIS" in res_ol.raw_response

        res_ask = ollama_advisor.ask("How do I fix the nc alert?", events=events)
        assert "OLLAMA_ANALYSIS" in res_ask.raw_response

        # 2) OpenAI-compatible local server backend
        oai_advisor = LocalAIAdvisor(
            storage=storage,
            config={
                "ai_backend": "openai_local",
                "ai_endpoint": f"http://127.0.0.1:{port}",
                "ai_model": "auto",
                "ai_auto_start": False,
            },
        )
        st_oai = oai_advisor.detect_status(auto_start=False)
        assert st_oai.active_backend == "openai_local"
        assert st_oai.selected_model == "local-gguf-model"

        res_oai = oai_advisor.generate_tips_and_guide(events=events)
        assert res_oai.backend_used == "openai_local"
        assert "OPENAI_LOCAL_ANALYSIS" in res_oai.raw_response
        assert len(captured_requests) >= 3
    finally:
        server.shutdown()
        server.server_close()


def test_cli_ai_flags_and_html_report(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("SHELLSENSE_HOME", str(tmp_path))
    storage = LocalStorage(base_dir=tmp_path)
    storage.save_config({"ai_backend": "builtin", "ai_auto_start": False})
    run_demo_simulation(storage=storage, clear_existing=True, resolve_dns=False)

    assert cli.main(["--ai-status"]) == 0
    assert "Active Backend" in capsys.readouterr().out

    assert cli.main(["--ai-summary"]) == 0
    out_summary = capsys.readouterr().out
    assert "ShellSense" in out_summary

    assert cli.main(["--ai-tips"]) == 0
    out_tips = capsys.readouterr().out
    assert "Tips" in out_tips

    assert cli.main(["--ai-explain-latest"]) == 0
    out_explain = capsys.readouterr().out
    assert "Event Explanation" in out_explain

    assert cli.main(["--ai-ask", "why was nc flagged"]) == 0
    out_ask = capsys.readouterr().out
    assert "198.51.100.42" in out_ask

    report = HTMLExporter(storage=storage).export_report(report_date="2026-12-03")
    html_text = report.read_text(encoding="utf-8")
    assert "Local AI Security Briefing" in html_text
    assert "Prioritized Tips" in html_text


def test_tui_ai_advisor_tab_and_shortcut(tmp_path: Path):
    async def _run():
        storage = LocalStorage(base_dir=tmp_path)
        storage.save_config({"ai_backend": "builtin", "ai_auto_start": False})
        app = ShellSenseApp(storage=storage, start_in_demo=False, poll_interval=10.0)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.press("d")
            await pilot.pause()
            assert len(app.events) >= 4

            # Press '8' to open AI Advisor tab
            await pilot.press("8")
            await pilot.pause(0.3)
            assert app.query_one("#main-tabs").active == "tab-ai"

            await pilot.click("#btn-ai-tips")
            await pilot.pause(0.3)

            await pilot.click("#btn-ai-explain")
            await pilot.pause(0.3)

            app.query_one("#in-ai-ask").value = "explain secret leak"
            await pilot.click("#btn-ai-ask")
            await pilot.pause(0.3)

            # Switch to Monitor and press 'a' shortcut for AI Explain
            await pilot.press("1")
            await pilot.pause()
            await pilot.press("a")
            await pilot.pause(0.3)
            assert app.query_one("#main-tabs").active == "tab-ai"

            # Verify one-click model switcher buttons update config cleanly
            auto_btn = next(
                bid for bid, tgt in app._model_button_targets.items() if tgt == "auto"
            )
            await pilot.click(f"#{auto_btn}")
            await pilot.pause(0.2)
            assert app.config["ai_backend"] == "auto"
            builtin_btn = next(
                bid for bid, tgt in app._model_button_targets.items() if tgt == "builtin"
            )
            await pilot.click(f"#{builtin_btn}")
            await pilot.pause(0.2)
            assert app.config["ai_backend"] == "builtin"

            await pilot.press("q")
            await pilot.pause()

    asyncio.run(_run())
