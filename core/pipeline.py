"""Unified ShellSense 2.0 Analysis Pipeline & Stdin Event Collector."""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.behavior_engine import BehaviorEngine
from core.env_monitor import EnvMonitor
from core.keystroke_dynamics import KeystrokeDynamicsAnalyzer
from core.network_correlator import NetworkCorrelator
from core.redactor import SecretRedactor
from core.risk_engine import RiskEngine, severity_from_score
from core.storage import LocalStorage
from core.system_impact import SystemImpactCorrelator


class ShellSensePipeline:
    """Runs privacy-first redaction and multi-engine behavioral/security analysis."""

    def __init__(
        self,
        storage: Optional[LocalStorage] = None,
        live_probe: bool = True,
        resolve_dns: bool = True,
    ) -> None:
        self.storage = storage or LocalStorage()
        self.config = self.storage.load_config()
        self.live_probe = live_probe
        self.resolve_dns = resolve_dns

        self.redactor = SecretRedactor(
            entropy_threshold=float(self.config.get("entropy_threshold", 4.2))
        )
        self.risk_engine = RiskEngine()
        self.env_monitor = EnvMonitor()
        c_helper = self.storage.bin_dir / "shellsense_helper"
        self.network_correlator = NetworkCorrelator(c_helper_path=c_helper)
        self.system_impact = SystemImpactCorrelator()
        self.behavior_engine = BehaviorEngine(
            storage=self.storage,
            sudo_spike_threshold=int(self.config.get("sudo_spike_threshold", 3)),
        )
        self.keystroke_analyzer = KeystrokeDynamicsAnalyzer()

    def process_event(
        self,
        raw_event: Dict[str, Any],
        persist: bool = True,
        update_profile: bool = True,
    ) -> Dict[str, Any]:
        """Analyze a raw shell event; redact secrets FIRST before any storage or return."""
        if not isinstance(raw_event, dict):
            raw_event = {}
        raw_command = str(raw_event.get("command") or "")
        raw_env = raw_event.get("env") if isinstance(raw_event.get("env"), dict) else {}

        # STAGE 1 (CRITICAL): Redact secrets in memory BEFORE anything else
        redaction = self.redactor.redact_command(raw_command)
        safe_command = redaction.redacted_command
        safe_env = self.redactor.redact_env(raw_env)

        # Explicitly drop any raw command reference
        del raw_command

        pid = raw_event.get("pid")
        pid_int: Optional[int] = None
        if not isinstance(pid, bool) and isinstance(pid, (int, str)) and str(pid).isdigit():
            parsed_pid = int(pid)
            if parsed_pid > 0:
                pid_int = parsed_pid

        cwd = str(raw_event.get("cwd") or os.getcwd())
        exit_code_raw = raw_event.get("exit_code", 0)
        exit_code = 0
        if not isinstance(exit_code_raw, bool) and isinstance(exit_code_raw, (int, str)):
            s_code = str(exit_code_raw).strip()
            if s_code.lstrip("-").isdigit() and s_code != "-":
                exit_code = int(s_code)

        ts_iso = str(
            raw_event.get("timestamp")
            or datetime.now(timezone.utc).isoformat(timespec="seconds")
        )
        try:
            epoch_val = raw_event.get("epoch")
            epoch_ts = float(epoch_val) if epoch_val is not None else time.time()
        except (TypeError, ValueError):
            epoch_ts = time.time()
        source = str(raw_event.get("source") or "shell_hook")

        # The bash hook starts a new process per command, so reload what came before
        session_id = str(pid_int) if source == "bash_hook" and pid_int else None
        if session_id:
            saved_env = self.behavior_engine.load_session(session_id).get("env") or {}
            self.env_monitor = EnvMonitor(saved_env.get("baseline"))
            self.env_monitor.last_seen.update(saved_env.get("last_seen") or {})
            last = self.behavior_engine.profile.get("last_sensitive") or {}
            if last.get("session") == session_id:
                self.network_correlator.record_sensitive_access([last["path"]], ts=last["ts"])

        # STAGE 2: Command risk, privilege, sensitive paths & payload obfuscation
        risk_res = self.risk_engine.analyze(safe_command)
        if risk_res.sensitive_paths_hit:
            self.network_correlator.record_sensitive_access(risk_res.sensitive_paths_hit, ts=epoch_ts)
            if session_id:
                self.behavior_engine.profile["last_sensitive"] = {
                    "session": session_id,
                    "path": risk_res.sensitive_paths_hit[0],
                    "ts": epoch_ts,
                }

        # STAGE 3: Environment monitor (PATH, LD_PRELOAD, LD_LIBRARY_PATH)
        env_res = self.env_monitor.analyze(safe_command, safe_env)

        # STAGE 4: Network & outbound socket correlation
        net_res = self.network_correlator.analyze(
            safe_command,
            pid=pid_int,
            now_ts=epoch_ts,
            resolve=self.resolve_dns,
            live_probe=self.live_probe,
        )

        # STAGE 5: System impact correlation
        sys_res = self.system_impact.analyze(
            safe_command,
            pid=pid_int,
            probe_procfs=self.live_probe,
        )

        # STAGE 6: User behavior baseline & anomaly detection
        beh_res = self.behavior_engine.analyze_and_update(
            safe_command,
            cwd=cwd,
            uses_sudo=risk_res.uses_sudo,
            update_profile=update_profile,
        )

        if session_id and update_profile:
            self.behavior_engine.save_session(
                session_id,
                env={"baseline": self.env_monitor.baseline, "last_seen": self.env_monitor.last_seen},
            )

        # STAGE 7: Privacy-preserving keystroke dynamics
        ks_baseline = self.behavior_engine.profile.get("keystroke_baseline", {})
        bs_raw = raw_event.get("backspace_count", 0)
        try:
            bs_int = max(0, int(bs_raw)) if not isinstance(bs_raw, bool) and bs_raw is not None else 0
        except (TypeError, ValueError):
            bs_int = 0
        ks_res = self.keystroke_analyzer.analyze_from_timestamps(
            timestamps_ms=raw_event.get("keystroke_timestamps_ms"),
            backspace_count=bs_int,
            summary_stats=raw_event.get("keystroke_stats"),
            baseline=ks_baseline,
        )
        if update_profile and ks_res.has_data:
            self.behavior_engine.profile["keystroke_baseline"] = (
                self.keystroke_analyzer.update_baseline(ks_baseline, ks_res)
            )
            if self.storage is not None:
                self.storage.save_profile(self.behavior_engine.profile)

        # Combine explainable factors and compute overall risk score (0-100)
        command_risk_score = min(100, risk_res.score + redaction.risk_contribution + env_res.score)
        system_network_score = min(100, max(net_res.score, sys_res.score) + (15 if net_res.score and sys_res.score else 0))

        # Weighted overall score bounded 0-100, ensuring critical individual signals surface strongly
        peak_signal = max(
            command_risk_score,
            system_network_score,
            beh_res.anomaly_score,
            ks_res.anomaly_score,
        )
        weighted = int(
            round(
                0.45 * command_risk_score
                + 0.25 * system_network_score
                + 0.20 * beh_res.anomaly_score
                + 0.10 * ks_res.anomaly_score
            )
        )
        overall_risk = min(100, max(peak_signal, weighted))
        overall_severity = severity_from_score(overall_risk)

        all_factors: List[str] = []
        if redaction.has_leak:
            for f in redaction.findings:
                ent_note = f" (entropy {f.entropy:.2f})" if f.entropy > 0 else ""
                all_factors.append(f"+{redaction.risk_contribution} SECRET LEAK WARNING: {f.description}{ent_note}")
        all_factors.extend(f.format() for f in risk_res.factors)
        all_factors.extend(env_res.factors)
        all_factors.extend(net_res.factors)
        all_factors.extend(sys_res.factors)
        all_factors.extend(beh_res.factors)
        all_factors.extend(ks_res.factors)

        alert_threshold = int(self.config.get("alert_threshold", 45))
        is_alert = overall_risk >= alert_threshold or redaction.has_leak

        alert_title: Optional[str] = None
        if redaction.has_leak:
            alert_title = "SECRET LEAK WARNING"
        elif env_res.ld_injection_detected:
            alert_title = "LD_PRELOAD / LIBRARY INJECTION"
        elif env_res.path_hijack_detected:
            alert_title = "PATH HIJACKING DETECTED"
        elif risk_res.is_remote_exec:
            alert_title = "REMOTE SCRIPT EXECUTION"
        elif net_res.raw_ip_destination or net_res.post_sensitive_access:
            alert_title = "SUSPICIOUS OUTBOUND NETWORK"
        elif ks_res.anomaly_score >= alert_threshold:
            alert_title = "UNUSUAL TYPING"
        elif overall_risk >= alert_threshold:
            alert_title = f"{overall_severity} RISK COMMAND"

        analyzed_event: Dict[str, Any] = {
            "id": str(uuid.uuid4())[:8],
            "timestamp": ts_iso,
            "epoch": epoch_ts,
            "source": source,
            "pid": pid_int,
            "cwd": cwd,
            "exit_code": exit_code,
            "command": safe_command,
            "env": safe_env,
            "scores": {
                "command_risk": command_risk_score,
                "user_anomaly": beh_res.anomaly_score,
                "keystroke_anomaly": ks_res.anomaly_score,
                "system_network_impact": system_network_score,
                "overall_risk": overall_risk,
            },
            "severity": overall_severity,
            "is_alert": is_alert,
            "alert_title": alert_title,
            "factors": all_factors,
            "redaction": redaction.to_dict(),
            "risk_details": risk_res.to_dict(),
            "env_analysis": env_res.to_dict(),
            "network_analysis": net_res.to_dict(),
            "system_impact": sys_res.to_dict(),
            "behavior_analysis": beh_res.to_dict(),
            "keystroke_dynamics": ks_res.to_dict(),
        }

        if persist and self.storage is not None:
            self.storage.append_event(analyzed_event)

        return analyzed_event


def main() -> int:
    """Read a JSON event from stdin (used by hooks/shellsense_hook.sh) and process it."""
    raw_input = sys.stdin.read().strip()
    if not raw_input:
        return 0
    try:
        payload = json.loads(raw_input)
    except json.JSONDecodeError:
        return 1

    pipeline = ShellSensePipeline()
    pipeline.process_event(payload, persist=True, update_profile=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
