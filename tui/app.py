"""ShellSense 2.0 Textual TUI Dashboard (`btop`-inspired split-pane security monitor)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
import re
from typing import Any, Dict, List, Optional

from rich.console import Group
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    Static,
    Switch,
    TabbedContent,
    TabPane,
)

from core.ai_advisor import (
    AIInsight,
    LocalAIAdvisor,
    apply_model_selection,
    list_available_local_models,
    quick_tip_for_event,
)
from core.history_workflows import HistoryWorkflowAnalyzer
from core.html_exporter import HTMLExporter
from core.keystroke_dynamics import LEARNING_SAMPLES
from core.pipeline import ShellSensePipeline
from core.storage import LocalStorage
from demo.simulate_events import build_demo_events


def _risk_style(score: int) -> str:
    if score >= 75:
        return "bold #d65d5d"
    if score >= 50:
        return "bold #d97757"
    if score >= 25:
        return "#e09f5a"
    return "#7fb069"


def _md_to_rich(text: str) -> str:
    """Convert lightweight Markdown from local LLMs into calm, clean Rich markup."""
    out: List[str] = []
    in_code = False
    for raw in (text or "").splitlines():
        safe = raw.replace("[", "\\[")
        stripped = safe.strip()
        if stripped.startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            out.append(f"  [#e09f5a]{safe}[/]")
            continue
        if stripped.startswith("#"):
            heading = stripped.lstrip("#").strip().strip("*")
            out.append(f"\n[bold #e09f5a]{heading}[/]")
            continue
        m_head = re.match(r"^\*\*([^*]+)\*\*:?$", stripped)
        if m_head:
            out.append(f"\n[bold #e09f5a]{m_head.group(1)}[/]")
            continue
        if stripped.startswith(("- ", "* ")):
            safe = "  • " + stripped[2:]
        safe = re.sub(r"\*\*([^*]+)\*\*", r"[bold #f4f2ed]\1[/]", safe)
        safe = re.sub(r"`([^`]+)`", r"[#e09f5a]\1[/]", safe)
        out.append(f"[#d8d6d0]{safe}[/]")
    return "\n".join(out).strip()


def _bar(score: int, width: int = 18) -> str:
    filled = max(0, min(width, int(round((score / 100.0) * width))))
    return "█" * filled + "░" * (width - filled)


class ShellSenseApp(App[None]):
    """Dark-themed btop-style Textual TUI for ShellSense 2.0."""

    TITLE = "ShellSense 2.0"
    SUB_TITLE = "Local Terminal Security & Behavior Monitor"

    CSS = """
    Screen {
        background: #141416;
        color: #e4e2dd;
    }
    Header {
        background: #1b1b1f;
        color: #e09f5a;
    }
    Footer {
        background: #1b1b1f;
        color: #8b8a85;
    }
    Footer > .footer--key {
        background: #25252b;
        color: #e09f5a;
    }
    Footer > .footer--description {
        color: #b4b2ac;
    }
    #status-strip {
        height: 2;
        background: #18181c;
        border-bottom: solid #2c2c33;
        padding: 0 2;
        content-align: left middle;
        color: #b4b2ac;
    }
    TabbedContent {
        height: 1fr;
    }
    Tabs {
        background: #18181c;
    }
    Tab {
        color: #8b8a85;
        padding: 0 2;
    }
    Tab:hover {
        color: #e4e2dd;
    }
    Tab.-active {
        color: #e09f5a;
        text-style: bold;
    }
    Underline > .underline--bar {
        color: #e09f5a;
        background: #28282f;
    }
    TabPane {
        padding: 1 2 0 2;
    }
    .split-row {
        height: 1fr;
    }
    .left-pane {
        width: 58%;
        border-right: solid #2c2c33;
        background: #141416;
        padding: 0 2 0 0;
        margin-right: 2;
    }
    .right-pane {
        width: 42%;
        background: #141416;
        padding: 0 1;
    }
    .full-pane {
        height: 1fr;
        background: #141416;
        padding: 0 1;
    }
    .pane-title {
        color: #8b8a85;
        text-style: bold;
        padding-bottom: 1;
    }
    DataTable {
        height: 1fr;
        background: #141416;
    }
    DataTable > .datatable--header {
        background: #1b1b1f;
        color: #8b8a85;
        text-style: bold;
    }
    DataTable > .datatable--cursor {
        background: #2b241b;
        color: #f4f2ed;
        text-style: bold;
    }
    DataTable > .datatable--hover {
        background: #1f1f24;
    }
    .setting-row {
        height: 3;
        align: left middle;
        margin-bottom: 0;
    }
    .setting-label {
        width: 34;
        color: #b4b2ac;
    }
    Input {
        width: 24;
        background: #1a1a1f;
        border: solid #32323a;
        color: #e4e2dd;
    }
    Input:focus {
        border: solid #e09f5a;
    }
    Switch {
        background: #1b1b1f;
        border: solid #32323a;
    }
    Switch.-on > .switch--slider {
        color: #7fb069;
    }
    #in-ai-ask {
        width: 1fr;
        margin-right: 1;
    }
    #in-ai-endpoint {
        width: 34;
    }
    #ai-status-banner {
        height: 2;
        background: #141416;
        border-bottom: solid #2c2c33;
        padding: 0;
        margin-bottom: 1;
        content-align: left middle;
        color: #b4b2ac;
    }
    #ai-model-container {
        height: auto;
        margin-bottom: 1;
    }
    .model-bar-label {
        width: 8;
        height: 3;
        content-align: left middle;
        color: #8b8a85;
    }
    .model-btn {
        min-width: 8;
        height: 3;
        margin-right: 1;
        padding: 0 1;
    }
    #ai-output-scroll {
        height: 1fr;
        border-top: solid #2c2c33;
        background: #141416;
        padding: 1 0;
        margin-top: 1;
    }
    Button {
        height: 3;
        min-width: 12;
        margin-right: 1;
        background: #1e1e23;
        color: #d8d6d0;
        border: solid #34343c;
        text-style: none;
    }
    Button:hover {
        background: #27272e;
        border: solid #6a6a76;
        color: #f4f2ed;
    }
    Button:focus {
        background: #2b241b;
        border: solid #e09f5a;
        color: #e09f5a;
        text-style: bold;
    }
    Button.-primary {
        background: #1e1e23;
        border: solid #a67642;
        color: #e09f5a;
    }
    Button.-primary:focus, Button.-primary:hover {
        background: #2b241b;
        border: solid #e09f5a;
        color: #f4d3a1;
    }
    Button.-success {
        background: #1e1e23;
        border: solid #4f6d46;
        color: #9ec48d;
    }
    Button.-success:focus, Button.-success:hover {
        background: #1f291d;
        border: solid #7fb069;
        color: #c5e3b7;
    }
    Button.-warning {
        background: #1e1e23;
        border: solid #7a5c36;
        color: #d9a76c;
    }
    Button.-warning:focus, Button.-warning:hover {
        background: #2a2319;
        border: solid #e09f5a;
        color: #f4d3a1;
    }
    Button.-error {
        background: #1e1e23;
        border: solid #723b3b;
        color: #d68585;
    }
    Button.-error:focus, Button.-error:hover {
        background: #2b1b1b;
        border: solid #d65d5d;
        color: #f0a8a8;
    }
    #export-status {
        margin-top: 1;
        color: #7fb069;
    }
    """

    BINDINGS = [
        Binding("1", "switch_tab('tab-monitor')", "1:Monitor"),
        Binding("2", "switch_tab('tab-ai')", "2:AI"),
        Binding("3", "switch_tab('tab-security')", "3:Security"),
        Binding("4", "switch_tab('tab-behavior')", "4:Typing"),
        Binding("5", "switch_tab('tab-sysnet')", "5:Sys/Net"),
        Binding("6", "switch_tab('tab-settings')", "6:Settings"),
        Binding("f", "toggle_alerts", "Alerts only"),
        Binding("a", "ai_explain_selected", "AI Explain"),
        Binding("e", "export_html", "Export HTML"),
        Binding("d", "toggle_demo", "Demo Sim"),
        Binding("r", "refresh_data", "Refresh"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(
        self,
        storage: Optional[LocalStorage] = None,
        start_in_demo: bool = False,
        poll_interval: float = 1.5,
    ) -> None:
        super().__init__()
        self.storage = storage or LocalStorage()
        self.config = self.storage.load_config()
        self.events: List[Dict[str, Any]] = []
        self.start_in_demo = start_in_demo
        self.demo_running: bool = start_in_demo or bool(self.config.get("demo_mode", False))
        self.poll_interval = poll_interval
        self._demo_queue: List[Dict[str, Any]] = []
        self._demo_pipeline: Optional[ShellSensePipeline] = None
        self._last_event_count: int = -1
        self._selected_event: Optional[Dict[str, Any]] = None
        self.alerts_only: bool = False
        self._ai_busy: bool = False
        self._ai_tab_loaded: bool = False
        self.history_analyzer = HistoryWorkflowAnalyzer()
        self.exporter = HTMLExporter(storage=self.storage)
        self.ai_advisor = LocalAIAdvisor(storage=self.storage, config=self.config)
        self.last_report_path: Optional[Path] = None
        self._model_button_targets: Dict[str, str] = {}
        self._model_btn_seq: int = 0
        self._cached_ollama_models: List[str] = []

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static("", id="status-strip")
        with TabbedContent(initial="tab-monitor", id="main-tabs"):
            with TabPane("1 Monitor", id="tab-monitor"):
                with Horizontal(classes="split-row"):
                    with Vertical(classes="left-pane"):
                        yield Static("LIVE TERMINAL EVENT FEED (↑/↓ select)", classes="pane-title", id="feed-title")
                        yield DataTable(id="monitor-table", cursor_type="row")
                    with VerticalScroll(classes="right-pane"):
                        yield Static("EXPLAINABILITY & RISK BREAKDOWN", classes="pane-title")
                        yield Static("Select an event to inspect risk factors.", id="monitor-detail")

            with TabPane("2 AI Advisor", id="tab-ai"):
                with Vertical(classes="full-pane"):
                    yield Static("LOCAL AI SECURITY ADVISOR — EXPLANATIONS, TIPS & GUIDE", classes="pane-title")
                    yield Static("Probing local AI backend...", id="ai-status-banner")
                    with Vertical(id="ai-model-container"):
                        for row_idx, chunk in enumerate(self._model_choice_rows(probe_ollama=False)):
                            with Horizontal(classes="setting-row"):
                                if row_idx == 0:
                                    yield Label("Model:", classes="model-bar-label")
                                else:
                                    yield Label("", classes="model-bar-label")
                                for lbl, target in chunk:
                                    yield self._make_model_button(lbl, target)
                    with Horizontal(classes="setting-row"):
                        yield Button("Analyze All", id="btn-ai-full", variant="primary")
                        yield Button("Explain Event [a]", id="btn-ai-explain", variant="success")
                        yield Button("Tips & Guide", id="btn-ai-tips", variant="warning")
                        yield Button("AI Status", id="btn-ai-status")
                    with Horizontal(classes="setting-row"):
                        yield Input(
                            placeholder="Optional: ask local AI anything about ShellSense output...",
                            id="in-ai-ask",
                        )
                        yield Button("Ask AI", id="btn-ai-ask")
                    with VerticalScroll(id="ai-output-scroll"):
                        yield Static(
                            "Click [bold cyan]Analyze Everything[/] or [bold green]Tips & Hardening Guide[/] "
                            "to read all ShellSense telemetry and generate local AI explanations & guidance.",
                            id="ai-output",
                        )

            with TabPane("3 Security & Leaks", id="tab-security"):
                with Horizontal(classes="split-row"):
                    with Vertical(classes="left-pane"):
                        yield Static("ALERTS, PAYLOADS & REDACTED SECRET LEAKS", classes="pane-title")
                        yield DataTable(id="security-table", cursor_type="row")
                    with VerticalScroll(classes="right-pane"):
                        yield Static("ALERT FORENSICS", classes="pane-title")
                        yield Static("Select a flagged event to inspect leak/payload details.", id="security-detail")

            with TabPane("4 Typing & Habits", id="tab-behavior"):
                with VerticalScroll(classes="full-pane"):
                    yield Static("USER BEHAVIOR BASELINE VS CURRENT SESSION & KEYSTROKE DYNAMICS", classes="pane-title")
                    yield Static("", id="behavior-panel")
                    yield Static("TOP COMMANDS, FAILURES & SHELL ALIAS RECOMMENDATIONS", classes="pane-title")
                    yield Static("", id="workflows-panel")

            with TabPane("5 Sys / Net / Env", id="tab-sysnet"):
                with Horizontal(classes="split-row"):
                    with Vertical(classes="left-pane"):
                        yield Static("OUTBOUND SOCKET CORRELATIONS", classes="pane-title")
                        yield DataTable(id="network-table", cursor_type="row")
                    with VerticalScroll(classes="right-pane"):
                        yield Static("SYSTEM IMPACTS & ENVIRONMENT DIFFS", classes="pane-title")
                        yield Static("", id="sysenv-detail")

            with TabPane("6 Settings & Reports", id="tab-settings"):
                with VerticalScroll(classes="full-pane"):
                    yield Static("SHELLSENSE 2.0 LOCAL SETTINGS (~/.shellsense/config.json)", classes="pane-title")
                    with Horizontal(classes="setting-row"):
                        yield Label("Demo Simulation Mode [d]:", classes="setting-label")
                        yield Switch(value=self.demo_running, id="sw-demo")
                    with Horizontal(classes="setting-row"):
                        yield Label("Alert Risk Threshold (0-100):", classes="setting-label")
                        yield Input(value=str(self.config.get("alert_threshold", 45)), id="in-alert-thresh")
                    with Horizontal(classes="setting-row"):
                        yield Label("Entropy Threshold (bits/char):", classes="setting-label")
                        yield Input(value=str(self.config.get("entropy_threshold", 4.2)), id="in-entropy-thresh")
                    with Horizontal(classes="setting-row"):
                        yield Label("Sudo Spike Threshold (count):", classes="setting-label")
                        yield Input(value=str(self.config.get("sudo_spike_threshold", 3)), id="in-sudo-thresh")
                    with Horizontal(classes="setting-row"):
                        yield Button("Save Settings", id="btn-save-cfg", variant="primary")
                        yield Button("Export Report [e]", id="btn-export", variant="success")
                        yield Button("Reset Behavior Baseline", id="btn-reset-base", variant="warning")
                        yield Button("Clear Event Logs", id="btn-clear-logs", variant="error")
                    yield Static("", id="settings-status")
                    yield Static("LOCAL AI ADVISOR SETTINGS (100% Local & Free)", classes="pane-title")
                    with Horizontal(classes="setting-row"):
                        yield Label("AI Backend (auto/ollama/builtin):", classes="setting-label")
                        yield Input(value=str(self.config.get("ai_backend", "auto")), id="in-ai-backend")
                    with Horizontal(classes="setting-row"):
                        yield Label("AI Model (auto or e.g. qwen2.5:1.5b):", classes="setting-label")
                        yield Input(value=str(self.config.get("ai_model", "auto")), id="in-ai-model")
                    with Horizontal(classes="setting-row"):
                        yield Label("Local AI Endpoint (localhost):", classes="setting-label")
                        yield Input(value=str(self.config.get("ai_endpoint", "http://127.0.0.1:11434")), id="in-ai-endpoint")
                    yield Static("", id="export-status")
                    yield Static("", id="reports-summary")

        yield Footer()

    def on_mount(self) -> None:
        self.dark = True
        self._init_tables()
        if self.demo_running and not self.storage.load_events(limit=1):
            self._prepare_demo_queue()
        self._load_and_render(force=True)
        self._update_ai_status_banner(auto_start=False)
        if str(self.config.get("ai_backend", "auto")).lower() != "builtin":
            self._probe_and_populate_models()
        self.set_interval(self.poll_interval, self._on_tick)

    def _init_tables(self) -> None:
        mon = self.query_one("#monitor-table", DataTable)
        mon.add_columns("Time", "Risk", "Sev", "Command", "Alert")

        sec = self.query_one("#security-table", DataTable)
        sec.add_columns("Time", "Risk", "Alert Type", "Command (Redacted)")

        net = self.query_one("#network-table", DataTable)
        net.add_columns("PID", "Domain", "IP", "Port", "Proto", "Command")

    def _visible_events(self) -> List[Dict[str, Any]]:
        """Newest first, optionally only the alerts."""
        newest = list(reversed(self.events[-200:]))
        return [e for e in newest if e.get("is_alert")] if self.alerts_only else newest

    def action_toggle_alerts(self) -> None:
        self.alerts_only = not self.alerts_only
        self.query_one("#feed-title", Static).update(
            "ALERTS ONLY (press f for everything)" if self.alerts_only else "LIVE TERMINAL EVENT FEED (↑/↓ select)"
        )
        self.action_switch_tab("tab-monitor")
        self._render_monitor()

    def _prepare_demo_queue(self) -> None:
        self._demo_pipeline = ShellSensePipeline(
            storage=self.storage, live_probe=False, resolve_dns=False
        )
        self._demo_queue = build_demo_events()

    def _step_demo(self, batch: int = 2) -> bool:
        if not self.demo_running:
            return False
        if not self._demo_queue:
            return False
        if self._demo_pipeline is None:
            self._demo_pipeline = ShellSensePipeline(
                storage=self.storage, live_probe=False, resolve_dns=False
            )
        for _ in range(min(batch, len(self._demo_queue))):
            ev = self._demo_queue.pop(0)
            self._demo_pipeline.process_event(ev, persist=True, update_profile=True)
        return True

    def _on_tick(self) -> None:
        stepped = self._step_demo(batch=2)
        self._load_and_render(force=stepped)

    def action_switch_tab(self, tab_id: str) -> None:
        tabs = self.query_one("#main-tabs", TabbedContent)
        self.set_focus(None)
        tabs.active = tab_id
        focus_targets = {
            "tab-monitor": "#monitor-table",
            "tab-security": "#security-table",
            "tab-sysnet": "#network-table",
        }
        target_id = focus_targets.get(tab_id)
        if target_id:
            try:
                self.query_one(target_id, DataTable).focus()
            except Exception:
                pass
        if tab_id == "tab-ai" and not self._ai_tab_loaded:
            self._ai_tab_loaded = True
            self._run_ai_task("summary")

    def action_refresh_data(self) -> None:
        self._load_and_render(force=True)
        self.notify("Dashboard refreshed from local logs.")

    def action_toggle_demo(self) -> None:
        self.demo_running = not self.demo_running
        self.config["demo_mode"] = self.demo_running
        self.storage.save_config(self.config)
        sw = self.query_one("#sw-demo", Switch)
        if sw.value != self.demo_running:
            sw.value = self.demo_running
        if self.demo_running:
            self._prepare_demo_queue()
            self._step_demo(batch=4)
            self._load_and_render(force=True)
            self.notify("Demo Simulation ENABLED (safe replay active)")
        else:
            self._load_and_render(force=True)
            self.notify("Demo Simulation PAUSED")

    def action_export_html(self) -> None:
        events = self.storage.load_events()
        path = self.exporter.export_report(events=events)
        self.last_report_path = path
        msg = f"Standalone HTML report saved to: {path}"
        self.query_one("#export-status", Static).update(msg)
        self.notify(msg, title="HTML Report Exported")

    def _load_and_render(self, force: bool = False) -> None:
        limit = int(self.config.get("max_events_loaded", 2000))
        loaded = self.storage.load_events(limit=limit)
        if not force and len(loaded) == self._last_event_count:
            return
        self.events = loaded
        self._last_event_count = len(loaded)

        self._render_status_strip()
        self._render_monitor()
        self._render_security()
        self._render_behavior()
        self._render_sysnet()
        self._render_workflows()
        self._render_reports_summary()

    def _render_status_strip(self) -> None:
        total = len(self.events)
        alerts = sum(1 for e in self.events if e.get("is_alert"))
        leaks = sum(1 for e in self.events if e.get("redaction", {}).get("has_leak"))
        max_r = max((int(e.get("scores", {}).get("overall_risk", 0)) for e in self.events), default=0)
        demo_tag = "[bold #e09f5a]demo:on[/]" if self.demo_running else "[dim]demo:off[/]"
        text = (
            f"[bold #e09f5a]shellsense[/]  │  "
            f"[dim]events[/] [bold]{total}[/]   "
            f"[dim]alerts[/] [bold #d97757]{alerts}[/]   "
            f"[dim]leaks[/] [bold #d65d5d]{leaks}[/]   "
            f"[dim]peak[/] [{_risk_style(max_r)}]{max_r}/100[/]   "
            f"{demo_tag}   "
            f"[dim]typing[/] [bold]{self._typing_progress()}[/]   "
            f"[dim]{self.storage.root}[/]"
        )
        self.query_one("#status-strip", Static).update(text)

    def _typing_progress(self) -> str:
        learned = int(self.storage.load_profile().get("keystroke_baseline", {}).get("samples", 0))
        return "learned" if learned >= LEARNING_SAMPLES else f"learning {learned} of {LEARNING_SAMPLES}"

    def _render_monitor(self) -> None:
        table = self.query_one("#monitor-table", DataTable)
        table.clear()
        newest_first = self._visible_events()
        # Show the date too once the log covers more than one day
        many_days = len({str(e.get("timestamp", ""))[:10] for e in self.events}) > 1
        for idx, ev in enumerate(newest_first):
            stamp = str(ev.get("timestamp", ""))
            ts_short = f"{stamp[5:10]} {stamp[11:16]}" if many_days else stamp[11:19] or stamp
            score = int(ev.get("scores", {}).get("overall_risk", 0))
            sev = str(ev.get("severity", "LOW"))
            cmd = str(ev.get("command", ""))
            if len(cmd) > 48:
                cmd = cmd[:45] + "..."
            alert_lbl = str(ev.get("alert_title") or "-")
            table.add_row(
                ts_short,
                Text(f"{score:>3}", style=_risk_style(score)),
                Text(sev, style=_risk_style(score)),
                cmd,
                alert_lbl,
                key=str(idx),
            )
        if newest_first:
            self._show_monitor_detail(newest_first[0])
        else:
            self.query_one("#monitor-detail", Static).update(
                "No events logged yet. Press [bold cyan]d[/] to run the Safe Demo Simulation "
                "or source [bold]hooks/shellsense_hook.sh[/] in Bash."
            )

    def _show_monitor_detail(self, ev: Dict[str, Any]) -> None:
        self._selected_event = ev
        scores = ev.get("scores", {})
        cmd_r = int(scores.get("command_risk", 0))
        usr_a = int(scores.get("user_anomaly", 0))
        key_a = int(scores.get("keystroke_anomaly", 0))
        sys_n = int(scores.get("system_network_impact", 0))
        overall = int(scores.get("overall_risk", 0))
        sev = str(ev.get("severity", "LOW"))

        lines = [
            f"[bold]Timestamp:[/] {ev.get('timestamp', '')}   [bold]PID:[/] {ev.get('pid', '-')}   [bold]Exit:[/] {ev.get('exit_code', 0)}",
            f"[bold]CWD:[/] {ev.get('cwd', '')}",
            f"[bold]Command (Redacted):[/] [#e09f5a]{ev.get('command', '')}[/]",
            "",
            f"[bold]Risk Score Breakdown (0-100):[/]",
            f"  Command Risk         [{_risk_style(cmd_r)}]{_bar(cmd_r)} {cmd_r:>3}[/]",
            f"  User Anomaly         [{_risk_style(usr_a)}]{_bar(usr_a)} {usr_a:>3}[/]",
            f"  Keystroke Anomaly    [{_risk_style(key_a)}]{_bar(key_a)} {key_a:>3}[/]",
            f"  System/Net Impact    [{_risk_style(sys_n)}]{_bar(sys_n)} {sys_n:>3}[/]",
            f"  [bold]Overall Risk ({sev})[/]  [{_risk_style(overall)}]{_bar(overall)} {overall:>3}[/]",
            "",
            "[bold]Explainable Factors:[/]",
        ]
        factors = ev.get("factors", [])
        if factors:
            for fac in factors:
                lines.append(f"  • {fac}")
        else:
            lines.append("  • [green]Normal baseline activity (no risk triggers)[/]")

        lines.extend(
            [
                "",
                "[bold #e09f5a]Local AI Tip[/]",
                f"  [#d8d6d0]{quick_tip_for_event(ev)}[/]",
                "  [dim]Press [bold]a[/] for full explanation[/]",
            ]
        )
        self.query_one("#monitor-detail", Static).update("\n".join(lines))

    def _render_security(self) -> None:
        table = self.query_one("#security-table", DataTable)
        table.clear()
        flagged = [
            e
            for e in reversed(self.events)
            if e.get("is_alert")
            or e.get("redaction", {}).get("has_leak")
            or int(e.get("scores", {}).get("overall_risk", 0)) >= 25
        ]
        for idx, ev in enumerate(flagged[:150]):
            ts_short = str(ev.get("timestamp", ""))[11:19]
            score = int(ev.get("scores", {}).get("overall_risk", 0))
            title = ev.get("alert_title") or ev.get("severity", "ALERT")
            cmd = str(ev.get("command", ""))
            if len(cmd) > 52:
                cmd = cmd[:49] + "..."
            table.add_row(ts_short, Text(f"{score:>3}", style=_risk_style(score)), str(title), cmd, key=str(idx))

        if flagged:
            self._show_security_detail(flagged[0])
        else:
            self.query_one("#security-detail", Static).update("No security alerts or secret leaks detected yet.")

    def _show_security_detail(self, ev: Dict[str, Any]) -> None:
        self._selected_event = ev
        red = ev.get("redaction", {})
        lines = [
            f"[bold]Alert:[/] [{_risk_style(int(ev.get('scores', {}).get('overall_risk', 0)))}]{ev.get('alert_title') or ev.get('severity')}[/]",
            f"[bold]Redacted Command:[/] [#e09f5a]{ev.get('command', '')}[/]",
            "",
        ]
        if red.get("has_leak"):
            lines.append(f"[bold red]SECRET LEAK WARNING[/] (Max Entropy: {red.get('max_entropy', 0.0):.2f} bits/char)")
            for f in red.get("findings", []):
                lines.append(f"  • [{f.get('leak_type')}] {f.get('description')} (redacted={f.get('redacted')})")
            lines.append("")

        lines.append("[bold]Risk & Payload Factors:[/]")
        for fac in ev.get("factors", []):
            lines.append(f"  • {fac}")
        lines.extend(
            [
                "",
                "[bold #e09f5a]Local AI Tip[/]",
                f"  [#d8d6d0]{quick_tip_for_event(ev)}[/]",
                "  [dim]Press [bold]a[/] for full explanation[/]",
            ]
        )
        self.query_one("#security-detail", Static).update("\n".join(lines))

    def _render_behavior(self) -> None:
        profile = self.storage.load_profile()
        total_prof = int(profile.get("total_commands", 0))
        total_sudo = int(profile.get("total_sudo", 0))
        base_sudo_rate = (total_sudo / total_prof * 100.0) if total_prof else 0.0
        ks_base = profile.get("keystroke_baseline", {})

        session_cmds = len(self.events)
        session_sudo = sum(1 for e in self.events if e.get("risk_details", {}).get("uses_sudo"))
        session_sudo_rate = (session_sudo / session_cmds * 100.0) if session_cmds else 0.0

        # Latest keystroke stats
        ks_events = [e.get("keystroke_dynamics", {}) for e in self.events if e.get("keystroke_dynamics", {}).get("has_data")]
        latest_ks = ks_events[-1] if ks_events else {}

        tbl = Table(title=f"Baseline vs Current Session (typing: {self._typing_progress()})", expand=True, border_style="#323238")
        tbl.add_column("Metric", style="#b4b2ac")
        tbl.add_column("Stored Baseline (~/.shellsense/profile.json)", style="#7fb069")
        tbl.add_column("Current Session / Latest", style="#e09f5a")
        tbl.add_row("Total Commands Observed", str(total_prof), str(session_cmds))
        tbl.add_row("Sudo Usage Count (Rate)", f"{total_sudo} ({base_sudo_rate:.1f}%)", f"{session_sudo} ({session_sudo_rate:.1f}%)")
        tbl.add_row(
            "Typing Speed (keys/sec)",
            f"{float(ks_base.get('avg_keys_per_sec', 0.0)):.2f}",
            f"{float(latest_ks.get('keys_per_sec', 0.0)):.2f}" if latest_ks else "-",
        )
        tbl.add_row(
            "Avg Inter-Key Interval (ms)",
            f"{float(ks_base.get('avg_iki_ms', 0.0)):.1f} ms",
            f"{float(latest_ks.get('avg_iki_ms', 0.0)):.1f} ms" if latest_ks else "-",
        )
        tbl.add_row(
            "Backspace / Correction Rate",
            f"{float(ks_base.get('avg_correction_rate', 0.0)):.1f}%",
            f"{float(latest_ks.get('correction_rate_pct', 0.0)):.1f}%" if latest_ks else "-",
        )

        cmd_counts = profile.get("command_counts", {})
        top_cmds = sorted(cmd_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]
        top_str = ", ".join(f"{k} ({v})" for k, v in top_cmds) or "None yet"

        anomalous = [e for e in self.events if int(e.get("scores", {}).get("user_anomaly", 0)) > 0][-5:]
        anom_lines = [
            f"• [{e.get('scores', {}).get('user_anomaly')}] {e.get('command')} — {'; '.join(e.get('behavior_analysis', {}).get('factors', []))}"
            for e in anomalous
        ] or ["• No behavioral anomalies recorded yet."]

        panel = Panel.fit(
            f"[bold]Top Baseline Commands:[/] {top_str}\n\n"
            f"[bold]Recent Behavioral / Keystroke Anomalies:[/]\n" + "\n".join(anom_lines),
            border_style="#323238",
        )
        self.query_one("#behavior-panel", Static).update(Group(tbl, panel))

    def _render_sysnet(self) -> None:
        net_table = self.query_one("#network-table", DataTable)
        net_table.clear()

        sys_env_lines: List[str] = ["[bold #e09f5a]Environment Variable Diffs:[/]"]
        diff_count = 0
        sys_count = 0
        for ev in reversed(self.events):
            net = ev.get("network_analysis", {})
            for c in net.get("connections", []):
                net_table.add_row(
                    str(c.get("pid") or "-"),
                    str(c.get("domain") or "(raw IP)"),
                    str(c.get("ip") or "-"),
                    str(c.get("port") or "-"),
                    str(c.get("protocol") or "tcp"),
                    str(ev.get("command", ""))[:40],
                )
            for d in ev.get("env_analysis", {}).get("diffs", []):
                diff_count += 1
                sys_env_lines.append(
                    f"  • [bold #e09f5a]{d.get('variable')}[/]: {d.get('reason')} -> [dim]{d.get('new_value')}[/]"
                )
            for imp in ev.get("system_impact", {}).get("factors", []):
                sys_count += 1
                sys_env_lines.append(f"  • [#d97757]System Impact:[/] {imp} ({ev.get('command', '')[:45]})")

        if diff_count == 0 and sys_count == 0:
            sys_env_lines.append("  • No PATH/LD_PRELOAD diffs or service changes detected yet.")
        self.query_one("#sysenv-detail", Static).update("\n".join(sys_env_lines[:40]))

    def _render_workflows(self) -> None:
        # Never put real shell history on screen during a demo
        demo = self.start_in_demo or self.demo_running
        hist_cmds = [] if demo else self.history_analyzer.load_bash_history()
        analysis = self.history_analyzer.analyze(events=self.events, history_commands=hist_cmds)

        lines: List[str] = [
            f"[bold]Analyzed Commands:[/] {analysis.total_commands}   "
            f"[bold]Failed Commands Logged:[/] {len(analysis.failed_commands)}",
            "",
            "[bold #e09f5a]Top Commands:[/]",
        ]
        for cmd, cnt in analysis.top_base_commands[:8]:
            lines.append(f"  • {cmd:<16} {cnt}x")

        lines.append("")
        lines.append("[bold #d97757]Recent Failed Commands:[/]")
        if analysis.failed_commands:
            for fc in analysis.failed_commands[-6:]:
                lines.append(f"  • [#d65d5d]exit {fc['exit_code']}[/]  {fc['command']}")
        else:
            lines.append("  • None recorded.")

        lines.append("")
        lines.append("[bold #7fb069]Recommended Shell Aliases / Functions:[/]")
        if analysis.workflows:
            for wf in analysis.workflows:
                lines.append(f"  [bold]{wf.suggested_name}[/] ({wf.occurrences}x):")
                for sline in wf.snippet.splitlines():
                    lines.append(f"    [#7fb069]{sline}[/]")
        else:
            lines.append("  • Repeat a multi-command workflow (e.g., git status -> add -> commit -> push) to generate alias suggestions.")

        self.query_one("#workflows-panel", Static).update("\n".join(lines))

    def _render_reports_summary(self) -> None:
        total = len(self.events)
        sev_counts = Counter(str(e.get("severity", "LOW")).upper() for e in self.events)
        alerts = sum(1 for e in self.events if e.get("is_alert"))
        leaks = sum(1 for e in self.events if e.get("redaction", {}).get("has_leak"))
        net_cnt = sum(1 for e in self.events if e.get("network_analysis", {}).get("connections"))

        tbl = Table(title="Daily Session Summary", expand=True, border_style="#323238")
        tbl.add_column("Metric", style="#b4b2ac")
        tbl.add_column("Value", style="bold #e4e2dd")
        tbl.add_row("Total Events Logged", str(total))
        tbl.add_row("Total Alerts Triggered", str(alerts))
        tbl.add_row("Secret Leaks Redacted", str(leaks))
        tbl.add_row("Network Correlations", str(net_cnt))
        tbl.add_row(
            "Severity Breakdown",
            f"CRITICAL={sev_counts.get('CRITICAL', 0)}  HIGH={sev_counts.get('HIGH', 0)}  "
            f"MEDIUM={sev_counts.get('MEDIUM', 0)}  LOW={sev_counts.get('LOW', 0)}",
        )
        tbl.add_row("Reports Directory", str(self.storage.reports_dir))
        if self.last_report_path:
            tbl.add_row("Last Exported Report", str(self.last_report_path))
        self.query_one("#reports-summary", Static).update(tbl)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        table_id = event.data_table.id
        row_key = event.row_key.value if event.row_key else None
        if row_key is None or not row_key.isdigit():
            return
        idx = int(row_key)
        if table_id == "monitor-table":
            newest_first = self._visible_events()
            if 0 <= idx < len(newest_first):
                self._show_monitor_detail(newest_first[idx])
        elif table_id == "security-table":
            flagged = [
                e
                for e in reversed(self.events)
                if e.get("is_alert")
                or e.get("redaction", {}).get("has_leak")
                or int(e.get("scores", {}).get("overall_risk", 0)) >= 25
            ]
            if 0 <= idx < len(flagged):
                self._show_security_detail(flagged[idx])

    def on_switch_changed(self, event: Switch.Changed) -> None:
        if event.switch.id == "sw-demo" and event.value != self.demo_running:
            self.action_toggle_demo()

    def _build_model_choices(self, probe_ollama: bool = False) -> List[tuple[str, str]]:
        choices: List[tuple[str, str]] = [("Auto", "auto")]
        avail = list_available_local_models(storage=self.storage, probe_ollama=probe_ollama)
        ol_models = avail["ollama"] if probe_ollama else self._cached_ollama_models
        seen = {"auto", "builtin"}
        for name in ol_models:
            if name not in seen:
                seen.add(name)
                choices.append((name, name))
        for g_name in avail["gguf"]:
            if g_name not in seen:
                seen.add(g_name)
                short_lbl = g_name[:22] + "…" if len(g_name) > 23 else g_name
                choices.append((short_lbl, g_name))
        choices.append(("Built-in", "builtin"))
        return choices

    def _model_choice_rows(self, probe_ollama: bool = False, per_row: int = 4) -> List[List[tuple[str, str]]]:
        choices = self._build_model_choices(probe_ollama=probe_ollama)
        return [choices[i:i + per_row] for i in range(0, len(choices), per_row)]

    def _make_model_button(self, lbl: str, target: str) -> Button:
        self._model_btn_seq += 1
        btn_id = f"btn-model-{self._model_btn_seq}"
        self._model_button_targets[btn_id] = target
        variant = "primary" if self._is_model_target_active(target) else "default"
        return Button(lbl, id=btn_id, variant=variant, classes="model-btn")

    def _is_model_target_active(self, target: str) -> bool:
        backend = str(self.config.get("ai_backend", "auto")).lower()
        model = str(self.config.get("ai_model", "auto")).strip()
        if target == "auto":
            return backend == "auto" and model == "auto"
        if target == "builtin":
            return backend == "builtin"
        return model == target

    def _sync_model_button_variants(self) -> None:
        for btn_id, target in self._model_button_targets.items():
            try:
                btn = self.query_one(f"#{btn_id}", Button)
                btn.variant = "primary" if self._is_model_target_active(target) else "default"
            except Exception:
                pass

    async def _rebuild_model_buttons(self) -> None:
        try:
            box = self.query_one("#ai-model-container", Vertical)
        except Exception:
            return
        await box.remove_children()
        self._model_button_targets.clear()
        for row_idx, chunk in enumerate(self._model_choice_rows(probe_ollama=False)):
            widgets: List[Any] = [
                Label("Model:" if row_idx == 0 else "", classes="model-bar-label")
            ]
            for lbl, target in chunk:
                widgets.append(self._make_model_button(lbl, target))
            await box.mount(Horizontal(*widgets, classes="setting-row"))

    def _probe_and_populate_models(self) -> None:
        def _probe() -> None:
            ol = list_available_local_models(storage=self.storage, probe_ollama=True)["ollama"]
            if ol and ol != self._cached_ollama_models:
                self._cached_ollama_models = ol
                try:
                    self.call_from_thread(self.run_worker, self._rebuild_model_buttons())
                except Exception:
                    pass

        self.run_worker(_probe, thread=True, exclusive=False)

    def _switch_model(self, target: str) -> None:
        cfg = apply_model_selection(
            storage=self.storage,
            target=target,
            ollama_models=self._cached_ollama_models,
        )
        self.config = cfg
        self.ai_advisor.config = dict(cfg)
        for widget_id, key in (
            ("#in-ai-backend", "ai_backend"),
            ("#in-ai-model", "ai_model"),
            ("#in-ai-endpoint", "ai_endpoint"),
        ):
            try:
                self.query_one(widget_id, Input).value = str(cfg.get(key, ""))
            except Exception:
                pass
        self._sync_model_button_variants()
        self.notify(f"Switched AI model to {target}")

        def _refresh_banner() -> None:
            status = self.ai_advisor.detect_status(
                auto_start=bool(self.config.get("ai_auto_start", True))
            )
            try:
                self.call_from_thread(self._set_ai_status_banner, status)
            except Exception:
                pass

        self.run_worker(_refresh_banner, thread=True, exclusive=False)

    def _set_ai_status_banner(self, status: Any) -> None:
        if status.generative_llm_available:
            text = (
                f"[bold #7fb069]local ai ready[/]  •  [#e09f5a]{status.selected_model}[/] "
                f"[dim]({status.endpoint})[/]"
            )
        else:
            text = (
                f"[bold #e09f5a]offline advisor[/]  •  [#d8d6d0]{status.selected_model}[/] "
                f"[dim]({status.message})[/]"
            )
        try:
            self.query_one("#ai-status-banner", Static).update(text)
        except Exception:
            pass

    def _update_ai_status_banner(self, auto_start: bool = False) -> None:
        status = self.ai_advisor.detect_status(auto_start=auto_start)
        self._set_ai_status_banner(status)

    def _render_ai_insight(self, insight: AIInsight) -> None:
        blocks: List[str] = [
            f"[bold #e4e2dd]{insight.title.replace('[', '\\[')}[/]  "
            f"[dim]({insight.backend_used} · {insight.model_used})[/]"
        ]
        if insight.summary:
            blocks.append(f"[#b4b2ac]{insight.summary.replace('[', '\\[')}[/]")
        blocks.append("[#323238]" + ("─" * 64) + "[/]")

        if insight.raw_response:
            blocks.append(_md_to_rich(insight.raw_response))
        else:
            if insight.attack_chains:
                blocks.append("[bold #e09f5a]Patterns Detected[/]")
                blocks.extend(f"  • [#d8d6d0]{str(c).replace('[', '\\[')}[/]" for c in insight.attack_chains)
                blocks.append("")
            if insight.explanations:
                blocks.append("[bold #e09f5a]Key Findings[/]")
                blocks.extend(f"  • [#d8d6d0]{str(e).replace('[', '\\[')}[/]" for e in insight.explanations)
                blocks.append("")
            if insight.tips_and_guide:
                blocks.append("[bold #7fb069]Tips & Next Steps[/]")
                blocks.extend(
                    f"  {i}. [#d8d6d0]{str(t).replace('[', '\\[')}[/]"
                    for i, t in enumerate(insight.tips_and_guide, 1)
                )

        try:
            self.query_one("#ai-output", Static).update("\n".join(blocks))
        except Exception:
            pass

    def action_ai_explain_selected(self) -> None:
        tabs = self.query_one("#main-tabs", TabbedContent)
        self.set_focus(None)
        tabs.active = "tab-ai"
        self._ai_tab_loaded = True
        self._run_ai_task("explain")

    def _run_ai_task(self, mode: str, question: str = "") -> None:
        if self._ai_busy:
            self.notify("Local AI is still analyzing — please wait a moment.")
            return
        self._ai_busy = True
        try:
            self.query_one("#ai-output", Static).update(
                "[bold cyan]Local AI is reading ShellSense telemetry and generating analysis...[/]"
            )
        except Exception:
            pass

        events_snapshot = list(self.events)
        selected_ev = self._selected_event or max(
            events_snapshot,
            key=lambda e: int((e.get("scores") or {}).get("overall_risk", 0) or 0),
            default=None,
        )

        def _work() -> None:
            try:
                self.ai_advisor.config = dict(self.config)
                status = self.ai_advisor.detect_status(
                    auto_start=bool(self.config.get("ai_auto_start", True))
                )
                if mode == "status":
                    msg_lines = [
                        f"# Local AI Backend Status",
                        f"- **Active Engine:** `{status.active_backend}`",
                        f"- **Generative LLM Ready:** `{'Yes' if status.generative_llm_available else 'No (offline fallback)'}`",
                        f"- **Selected Model:** `{status.selected_model}`",
                        f"- **Endpoint:** `{status.endpoint}`",
                        f"- **Installed Models:** {', '.join(status.available_models) if status.available_models else 'None detected'}",
                        f"- **Details:** {status.message}",
                        "",
                        "To enable or update a fast local model via Ollama (free, 100% local):",
                        "`python3 shellsense.py --setup-ai`",
                    ]
                    insight = AIInsight(
                        title="Local AI Status",
                        backend_used=status.active_backend,
                        model_used=status.selected_model,
                        summary="",
                        raw_response="\n".join(msg_lines),
                        status_note=status.message,
                    )
                elif mode == "explain":
                    insight = self.ai_advisor.explain_event(
                        selected_ev or {}, all_events=events_snapshot
                    )
                elif mode == "tips":
                    insight = self.ai_advisor.generate_tips_and_guide(events=events_snapshot)
                elif mode == "ask":
                    insight = self.ai_advisor.ask(
                        question, events=events_snapshot, selected_event=selected_ev
                    )
                else:
                    insight = self.ai_advisor.analyze_session(events=events_snapshot)
            finally:
                self._ai_busy = False

            def _apply() -> None:
                self._update_ai_status_banner(auto_start=False)
                self._render_ai_insight(insight)

            try:
                self.call_from_thread(_apply)
            except Exception:
                pass

        self.run_worker(_work, thread=True, exclusive=False)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "in-ai-ask":
            q = event.value.strip()
            if q:
                self._run_ai_task("ask", question=q)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "btn-export":
            self.action_export_html()
        elif bid == "btn-refresh-rep":
            self._load_and_render(force=True)
        elif bid == "btn-ai-full":
            self._run_ai_task("summary")
        elif bid == "btn-ai-explain":
            self._run_ai_task("explain")
        elif bid == "btn-ai-tips":
            self._run_ai_task("tips")
        elif bid == "btn-ai-status":
            self._run_ai_task("status")
        elif bid == "btn-ai-ask":
            q = self.query_one("#in-ai-ask", Input).value.strip()
            self._run_ai_task("ask", question=q)
        elif bid and bid.startswith("btn-model-") and bid in self._model_button_targets:
            self._switch_model(self._model_button_targets[bid])
        elif bid == "btn-save-cfg":
            try:
                alert_t = int(self.query_one("#in-alert-thresh", Input).value.strip())
                entropy_t = float(self.query_one("#in-entropy-thresh", Input).value.strip())
                sudo_t = int(self.query_one("#in-sudo-thresh", Input).value.strip())
                if not (0 <= alert_t <= 100):
                    raise ValueError("Alert threshold must be between 0 and 100.")
                if not (0.5 <= entropy_t <= 8.0):
                    raise ValueError("Entropy threshold must be between 0.5 and 8.0.")
                if not (1 <= sudo_t <= 100):
                    raise ValueError("Sudo spike threshold must be between 1 and 100.")
                ai_backend = self.query_one("#in-ai-backend", Input).value.strip().lower() or "auto"
                if ai_backend not in {"auto", "ollama", "openai_local", "llamacpp", "builtin"}:
                    raise ValueError("AI backend must be auto, ollama, openai_local, llamacpp, or builtin.")
                ai_model = self.query_one("#in-ai-model", Input).value.strip() or "auto"
                ai_endpoint = self.query_one("#in-ai-endpoint", Input).value.strip() or "http://127.0.0.1:11434"
                self.config["alert_threshold"] = alert_t
                self.config["entropy_threshold"] = entropy_t
                self.config["sudo_spike_threshold"] = sudo_t
                self.config["ai_backend"] = ai_backend
                self.config["ai_model"] = ai_model
                self.config["ai_endpoint"] = ai_endpoint
                self.storage.save_config(self.config)
                self.ai_advisor.config = dict(self.config)
                self._sync_model_button_variants()
                self._update_ai_status_banner(auto_start=False)
                self.query_one("#settings-status", Static).update("[green]Settings saved to config.json.[/]")
                self.notify("Settings saved.")
            except ValueError as exc:
                self.query_one("#settings-status", Static).update(f"[red]Invalid threshold: {exc}[/]")
        elif bid == "btn-reset-base":
            self.storage.reset_profile()
            self._load_and_render(force=True)
            self.query_one("#settings-status", Static).update("[yellow]Behavior baseline reset.[/]")
            self.notify("Behavior baseline reset.")
        elif bid == "btn-clear-logs":
            self.storage.clear_events()
            self._demo_queue = []
            if self.demo_running:
                self.demo_running = False
                self.config["demo_mode"] = False
                self.storage.save_config(self.config)
                sw = self.query_one("#sw-demo", Switch)
                if sw.value:
                    sw.value = False
            self._load_and_render(force=True)
            self.query_one("#settings-status", Static).update("[yellow]Event logs cleared. Press 'd' to replay demo data.[/]")
            self.notify("Event logs cleared.")


def run_tui(start_in_demo: bool = False, storage: Optional[LocalStorage] = None) -> None:
    """Launch the ShellSense Textual TUI."""
    app = ShellSenseApp(start_in_demo=start_in_demo, storage=storage)
    app.run()


if __name__ == "__main__":
    run_tui()


