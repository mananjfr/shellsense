"""Standalone Self-Contained HTML Report Exporter (Zero External Dependencies)."""

from __future__ import annotations

import html
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.ai_advisor import LocalAIAdvisor
from core.history_workflows import HistoryWorkflowAnalyzer
from core.storage import LocalStorage


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def _format_rich_text(val: Any) -> str:
    """Escape HTML and format inline `code`, **bold**, and [Tag] badges cleanly."""
    escaped = _esc(val)
    escaped = re.sub(r"^\[([^\]]+)\]\s*", r"<span class='tag'>\1</span> ", escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"`([^`]+)`", r"<code class='pill'>\1</code>", escaped)
    return escaped


def _format_llm_markdown(text: str) -> str:
    """Render short LLM commentary into clean HTML paragraphs and bullet lists."""
    parts: List[str] = []
    in_list = False
    for raw in (text or "").splitlines():
        s = raw.strip()
        if not s:
            if in_list:
                parts.append("</ul>")
                in_list = False
            continue
        if s.startswith(("- ", "* ")):
            if not in_list:
                parts.append("<ul class='factors'>")
                in_list = True
            parts.append(f"<li>{_format_rich_text(s[2:].strip())}</li>")
        elif s.startswith("#"):
            if in_list:
                parts.append("</ul>")
                in_list = False
            parts.append(f"<p><strong>{_format_rich_text(s.lstrip('#').strip())}</strong></p>")
        else:
            if in_list:
                parts.append("</ul>")
                in_list = False
            parts.append(f"<p>{_format_rich_text(s)}</p>")
    if in_list:
        parts.append("</ul>")
    return "".join(parts)


def _severity_color(sev: str) -> str:
    return {
        "CRITICAL": "#b91c1c",
        "HIGH": "#c2410c",
        "MEDIUM": "#b45309",
        "LOW": "#3f6212",
    }.get(sev.upper(), "#52525b")


def _build_risk_distribution_svg(sev_counts: Dict[str, int]) -> str:
    """Render an inline SVG horizontal bar chart of severity distribution."""
    levels = [("CRITICAL", "#b91c1c"), ("HIGH", "#c2410c"), ("MEDIUM", "#b45309"), ("LOW", "#3f6212")]
    total = max(1, sum(sev_counts.values()))
    max_val = max([sev_counts.get(k, 0) for k, _ in levels] + [1])

    rows: List[str] = []
    y = 18
    for label, color in levels:
        count = sev_counts.get(label, 0)
        pct = (count / total) * 100.0
        bar_w = int((count / max_val) * 260) if count > 0 else 2
        rows.append(
            f'<text x="10" y="{y + 14}" fill="#3f3f46" font-size="12" font-family="monospace">{label:<8}</text>'
            f'<rect x="95" y="{y}" width="260" height="18" rx="1" fill="#e7e5df" />'
            f'<rect x="95" y="{y}" width="{bar_w}" height="18" rx="1" fill="{color}" />'
            f'<text x="365" y="{y + 14}" fill="#18181b" font-size="12" font-family="monospace">{count} ({pct:.1f}%)</text>'
        )
        y += 30

    height = y + 10
    return (
        f'<svg viewBox="0 0 460 {height}" width="100%" height="{height}" '
        f'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Risk Distribution Chart">'
        + "".join(rows)
        + "</svg>"
    )


def _build_timeline_svg(events: List[Dict[str, Any]]) -> str:
    """Render an inline SVG bar sparkline of risk scores over recent events."""
    sample = events[-40:]
    if not sample:
        return '<svg viewBox="0 0 460 120" width="100%" height="120" xmlns="http://www.w3.org/2000/svg"><text x="16" y="64" fill="#71717a" font-size="13">No events logged yet.</text></svg>'

    width = 460
    height = 135
    pad_x = 12
    pad_y = 14
    plot_w = width - pad_x * 2
    plot_h = height - pad_y * 2 - 16
    bar_step = plot_w / max(1, len(sample))
    bar_w = max(4.0, bar_step - 2.0)

    bars: List[str] = [
        f'<line x1="{pad_x}" y1="{pad_y + plot_h}" x2="{width - pad_x}" y2="{pad_y + plot_h}" stroke="#d6d3cd" stroke-width="1"/>',
        f'<line x1="{pad_x}" y1="{pad_y + int(plot_h * 0.25)}" x2="{width - pad_x}" y2="{pad_y + int(plot_h * 0.25)}" stroke="#d6d3cd" stroke-dasharray="3,3" stroke-width="1"/>',
    ]
    for idx, ev in enumerate(sample):
        score = int((ev.get("scores") or {}).get("overall_risk", 0) or 0)
        sev = str(ev.get("severity") or "LOW")
        color = _severity_color(sev)
        bh = max(3, int((score / 100.0) * plot_h))
        x = pad_x + idx * bar_step
        y = pad_y + (plot_h - bh)
        cmd_tip = _esc(str(ev.get("command", ""))[:60])
        bars.append(
            f'<rect x="{x:.1f}" y="{y}" width="{bar_w:.1f}" height="{bh}" rx="1" fill="{color}">'
            f"<title>{cmd_tip} (Risk {score})</title></rect>"
        )

    bars.append(
        f'<text x="{pad_x}" y="{height - 4}" fill="#52525b" font-size="11" font-family="monospace">'
        f"Last {len(sample)} commands (oldest -> newest)</text>"
    )
    return (
        f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" '
        f'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Risk Timeline Chart">'
        + "".join(bars)
        + "</svg>"
    )


class HTMLExporter:
    """Generates a self-contained HTML report from local JSONL logs."""

    def __init__(self, storage: Optional[LocalStorage] = None) -> None:
        self.storage = storage or LocalStorage()
        self.history_analyzer = HistoryWorkflowAnalyzer()

    def render_html(
        self,
        events: List[Dict[str, Any]],
        report_date: str,
        use_llm: bool = False,
    ) -> str:
        """Build standalone HTML document string from analyzed events."""
        total = len(events)
        alerts = [e for e in events if e.get("is_alert")]
        secret_leaks = [e for e in events if (e.get("redaction") or {}).get("has_leak")]
        net_events = [
            e for e in events if (e.get("network_analysis") or {}).get("connections")
        ]
        risk_scores = [int((e.get("scores") or {}).get("overall_risk", 0) or 0) for e in events]
        avg_risk = (sum(risk_scores) / total) if total else 0.0
        max_risk = max(risk_scores) if risk_scores else 0

        sev_counts = Counter(str(e.get("severity") or "LOW").upper() for e in events)
        dist_svg = _build_risk_distribution_svg(dict(sev_counts))
        timeline_svg = _build_timeline_svg(events)

        history_summary = self.history_analyzer.analyze(events=events)
        ai_cfg = dict(self.storage.load_config())
        if not use_llm:
            ai_cfg["ai_backend"] = "builtin"
        ai_insight = LocalAIAdvisor(storage=self.storage, config=ai_cfg).analyze_session(
            events=events, history_analysis=history_summary
        )
        ai_chains_html = (
            "<ul class='factors'>"
            + "".join(f"<li>{_format_rich_text(c)}</li>" for c in ai_insight.attack_chains)
            + "</ul>"
            if ai_insight.attack_chains
            else "<p class='muted'>No multi-step risky patterns found in this session.</p>"
        )
        ai_tips_html = (
            "<ol class='factors'>"
            + "".join(f"<li>{_format_rich_text(t)}</li>" for t in ai_insight.tips_and_guide)
            + "</ol>"
            if ai_insight.tips_and_guide
            else "<p class='muted'>Everything looks normal — no extra fixes needed.</p>"
        )
        ai_llm_block = (
            f"<div class='llm-box'>"
            f"<h3 style='font-size:0.95rem;color:#18181b;margin:0 0 8px 0'>Local AI Summary ({_esc(ai_insight.model_used)})</h3>"
            f"{_format_llm_markdown(ai_insight.raw_response)}"
            f"</div>"
            if ai_insight.raw_response
            else ""
        )

        # Top alerts sorted descending by risk
        top_alerts = sorted(
            alerts or events,
            key=lambda e: int((e.get("scores") or {}).get("overall_risk", 0) or 0),
            reverse=True,
        )[:25]

        alert_rows = []
        for ev in top_alerts:
            scores = ev.get("scores") or {}
            overall = int(scores.get("overall_risk", 0) or 0)
            sev = str(ev.get("severity") or "LOW")
            color = _severity_color(sev)
            factors = ev.get("factors") or []
            factor_html = (
                "<ul class='factors'>"
                + "".join(f"<li>{_esc(f)}</li>" for f in factors)
                + "</ul>"
                if factors
                else "<span class='muted'>No risk factors triggered</span>"
            )
            title = ev.get("alert_title") or sev
            alert_rows.append(
                f"<tr>"
                f"<td class='mono'>{_esc(ev.get('timestamp', ''))}</td>"
                f"<td><span class='badge' style='background:{color}'>{_esc(sev)} ({overall})</span><div class='sub'>{_esc(title)}</div></td>"
                f"<td class='mono cmd'>{_esc(ev.get('command', ''))}</td>"
                f"<td>{factor_html}</td>"
                f"</tr>"
            )

        net_rows = []
        for ev in net_events:
            net_obj = ev.get("network_analysis") or {}
            conns = net_obj.get("connections") or []
            indicators = net_obj.get("factors") or []
            for c in conns:
                net_rows.append(
                    f"<tr>"
                    f"<td class='mono'>{_esc(ev.get('timestamp', ''))}</td>"
                    f"<td class='mono'>{_esc(c.get('pid', '-'))}</td>"
                    f"<td class='mono'>{_esc(c.get('domain') or '(raw IP)')}</td>"
                    f"<td class='mono'>{_esc(c.get('ip', '-'))}</td>"
                    f"<td class='mono'>{_esc(c.get('port', '-'))} / {_esc(c.get('protocol', 'tcp'))}</td>"
                    f"<td class='mono cmd'>{_esc(ev.get('command', ''))}</td>"
                    f"<td>{_esc('; '.join(str(x) for x in indicators) or 'Standard')}</td>"
                    f"</tr>"
                )

        env_rows = []
        for ev in events:
            diffs = (ev.get("env_analysis") or {}).get("diffs") or []
            for d in diffs:
                env_rows.append(
                    f"<tr>"
                    f"<td class='mono'>{_esc(ev.get('timestamp', ''))}</td>"
                    f"<td class='mono'>{_esc(d.get('variable', ''))}</td>"
                    f"<td class='mono'>{_esc(d.get('new_value', ''))}</td>"
                    f"<td>{_esc(d.get('reason', ''))}</td>"
                    f"</tr>"
                )

        wf_cards = []
        for wf in history_summary.workflows:
            wf_cards.append(
                f"<div class='wf-card'>"
                f"<div class='wf-head'><strong>{_esc(wf.suggested_name)}</strong> "
                f"<span class='muted'>({wf.occurrences}x · {_esc(wf.suggestion_type)})</span></div>"
                f"<pre class='wf-code'>{_esc(wf.snippet)}</pre>"
                f"</div>"
            )

        top_cmd_rows = "".join(
            f"<tr><td class='mono'>{_esc(cmd)}</td><td class='mono'>{cnt}</td></tr>"
            for cmd, cnt in history_summary.top_base_commands[:10]
        )

        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ShellSense 2.0 Security Report — {_esc(report_date)}</title>
  <style>
    :root {{
      --bg: #f6f5f1;
      --panel: #ffffff;
      --inset: #efede7;
      --border: #d6d3cd;
      --ink: #18181b;
      --muted: #52525b;
      --accent: #b45309;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 32px 24px;
      background: var(--bg);
      color: var(--ink);
      font-family: "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      line-height: 1.55;
    }}
    .container {{ max-width: 1140px; margin: 0 auto; }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
      border-bottom: 2px solid var(--ink);
      padding-bottom: 14px;
      margin-bottom: 22px;
      flex-wrap: wrap;
      gap: 12px;
    }}
    h1 {{ margin: 0; font-size: 1.55rem; letter-spacing: -0.02em; color: var(--ink); }}
    h2 {{
      font-size: 0.95rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      margin: 0 0 12px 0;
      padding-bottom: 6px;
      border-bottom: 1px solid var(--border);
      color: var(--ink);
    }}
    .meta {{ color: var(--muted); font-size: 0.86rem; }}
    .cards {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      border: 1px solid var(--border);
      background: var(--panel);
      margin-bottom: 22px;
    }}
    .card {{
      padding: 14px 16px;
      border-right: 1px solid var(--border);
    }}
    .card:last-child {{ border-right: none; }}
    .card .label {{ color: var(--muted); font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.06em; }}
    .card .value {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 1.55rem;
      font-weight: 700;
      margin-top: 4px;
      color: var(--ink);
    }}
    .grid-2 {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
      gap: 18px;
      margin-bottom: 22px;
    }}
    .panel {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 2px;
      padding: 18px;
      margin-bottom: 20px;
      overflow-x: auto;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.86rem; }}
    th, td {{ text-align: left; padding: 9px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ color: var(--muted); font-weight: 600; font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.05em; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }}
    .cmd {{ color: #1e293b; word-break: break-all; max-width: 340px; }}
    .badge {{
      display: inline-block;
      padding: 2px 7px;
      border-radius: 2px;
      color: #ffffff;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-weight: 700;
      font-size: 0.74rem;
    }}
    .sub {{ font-size: 0.76rem; color: var(--muted); margin-top: 4px; }}
    .factors {{ margin: 0; padding-left: 18px; }}
    .factors li {{ margin-bottom: 6px; }}
    .pill {{
      background: #efede7;
      border: 1px solid #d6d3cd;
      border-radius: 3px;
      padding: 1px 5px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.84em;
      color: #18181b;
    }}
    .tag {{
      display: inline-block;
      background: #e7e5df;
      color: #3f3f46;
      border-radius: 3px;
      padding: 1px 6px;
      font-size: 0.76rem;
      font-weight: 600;
      margin-right: 4px;
    }}
    .llm-box {{
      margin-top: 14px;
      padding: 12px 14px;
      background: #f9f8f5;
      border: 1px solid var(--border);
      border-radius: 3px;
    }}
    .llm-box p {{ margin: 0 0 6px 0; }}
    .muted {{ color: var(--muted); }}
    .wf-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }}
    .wf-card {{ background: var(--inset); border: 1px solid var(--border); border-radius: 2px; padding: 12px; }}
    .wf-head {{ margin-bottom: 8px; }}
    .wf-code {{
      margin: 0;
      padding: 10px;
      background: #18181b;
      border-radius: 2px;
      color: #f4f4f5;
      font-size: 0.8rem;
      overflow-x: auto;
      white-space: pre-wrap;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>ShellSense — Terminal Security &amp; Behavior Report</h1>
        <div class="meta">100% Local Offline Analysis · Privacy-First Redacted Logs</div>
      </div>
      <div class="meta">Report Date: <strong>{_esc(report_date)}</strong> · Generated: {_esc(generated_at)}</div>
    </header>

    <section class="cards">
      <div class="card"><div class="label">Events Analyzed</div><div class="value">{total}</div></div>
      <div class="card"><div class="label">Security Alerts</div><div class="value" style="color:#c2410c">{len(alerts)}</div></div>
      <div class="card"><div class="label">Secret Leaks Redacted</div><div class="value" style="color:#b91c1c">{len(secret_leaks)}</div></div>
      <div class="card"><div class="label">Network Events</div><div class="value" style="color:#b45309">{len(net_events)}</div></div>
      <div class="card"><div class="label">Max / Avg Risk</div><div class="value">{max_risk} <span style="font-size:0.95rem;color:#52525b">/ {avg_risk:.1f}</span></div></div>
    </section>

    <section class="grid-2">
      <div class="panel">
        <h2>Risk Severity Distribution</h2>
        {dist_svg}
      </div>
      <div class="panel">
        <h2>Command Risk Timeline</h2>
        {timeline_svg}
      </div>
    </section>

    <section class="panel">
      <h2>Local AI Security Briefing &amp; Remediation Guide <span class="muted" style="font-size:0.85rem">({_esc(ai_insight.backend_used)} · {_esc(ai_insight.model_used)})</span></h2>
      <p>{_esc(ai_insight.summary)}</p>
      <div class="grid-2" style="margin-bottom:0">
        <div>
          <h3 style="font-size:0.95rem;color:#b45309;margin:8px 0">What Patterns Were Spotted</h3>
          {ai_chains_html}
        </div>
        <div>
          <h3 style="font-size:0.95rem;color:#3f6212;margin:8px 0">Simple Next Steps &amp; Prioritized Tips</h3>
          {ai_tips_html}
        </div>
      </div>
      {ai_llm_block}
    </section>

    <section class="panel">
      <h2>Top Security Alerts &amp; Explainable Risk Breakdowns</h2>
      <table>
        <thead><tr><th>Timestamp</th><th>Severity / Alert</th><th>Command (Redacted)</th><th>Risk Factors</th></tr></thead>
        <tbody>{''.join(alert_rows) if alert_rows else '<tr><td colspan="4" class="muted">No events recorded.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="panel">
      <h2>Network &amp; Outbound Socket Correlations</h2>
      <table>
        <thead><tr><th>Timestamp</th><th>PID</th><th>Domain</th><th>IP</th><th>Port / Proto</th><th>Command</th><th>Indicators</th></tr></thead>
        <tbody>{''.join(net_rows) if net_rows else '<tr><td colspan="7" class="muted">No network-capable commands recorded.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="panel">
      <h2>Environment Baseline Diffs (PATH / LD_PRELOAD / LD_LIBRARY_PATH)</h2>
      <table>
        <thead><tr><th>Timestamp</th><th>Variable</th><th>Observed Value</th><th>Reason</th></tr></thead>
        <tbody>{''.join(env_rows) if env_rows else '<tr><td colspan="4" class="muted">No environment hijacking or diffs detected.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="grid-2">
      <div class="panel">
        <h2>Top Commands</h2>
        <table>
          <thead><tr><th>Executable</th><th>Count</th></tr></thead>
          <tbody>{top_cmd_rows if top_cmd_rows else '<tr><td colspan="2" class="muted">No commands yet.</td></tr>'}</tbody>
        </table>
      </div>
      <div class="panel">
        <h2>Workflow &amp; Alias Recommendations</h2>
        <div class="wf-grid">
          {''.join(wf_cards) if wf_cards else '<div class="muted">Run more repeated command workflows to unlock alias recommendations.</div>'}
        </div>
      </div>
    </section>
  </div>
</body>
</html>
"""

    def export_report(
        self,
        events: Optional[List[Dict[str, Any]]] = None,
        report_date: Optional[str] = None,
        output_path: Optional[Path] = None,
        use_llm: bool = False,
    ) -> Path:
        """Write standalone HTML report to ~/.shellsense/reports/report_<date>.html."""
        if events is None:
            events = self.storage.load_events()
        date_str = report_date or datetime.now().strftime("%Y-%m-%d")
        target = output_path or (self.storage.reports_dir / f"report_{date_str}.html")
        target.parent.mkdir(parents=True, exist_ok=True)
        html_doc = self.render_html(events, date_str, use_llm=use_llm)
        target.write_text(html_doc, encoding="utf-8")
        return target
