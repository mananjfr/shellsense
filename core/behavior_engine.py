"""User Behavior Baseline Profiler & Anomaly Engine (~/.shellsense/profile.json)."""

from __future__ import annotations

import os
import shlex
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.storage import LocalStorage


@dataclass
class BehaviorAnalysis:
    """Result of comparing current command/session behavior to user baseline."""

    anomaly_score: int = 0
    factors: List[str] = field(default_factory=list)
    base_command: str = ""
    session_sudo_count: int = 0
    baseline_sudo_rate: float = 0.0
    is_new_command: bool = False
    is_new_directory: bool = False
    sudo_spike: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "anomaly_score": self.anomaly_score,
            "factors": self.factors,
            "base_command": self.base_command,
            "session_sudo_count": self.session_sudo_count,
            "baseline_sudo_rate": round(self.baseline_sudo_rate, 4),
            "is_new_command": self.is_new_command,
            "is_new_directory": self.is_new_directory,
            "sudo_spike": self.sudo_spike,
        }


def extract_base_command(command: str) -> str:
    """Extract the primary executable name, stripping leading env vars and sudo."""
    cmd = (command or "").strip()
    if not cmd:
        return ""
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = cmd.split()

    for tok in tokens:
        if "=" in tok and not tok.startswith("-"):
            continue
        if tok in {"sudo", "env", "nohup", "time", "command"}:
            continue
        return os.path.basename(tok)
    return os.path.basename(tokens[0]) if tokens else ""


class BehaviorEngine:
    """Maintains user command/workflow baselines and scores behavioral anomalies."""

    def __init__(self, storage: Optional[LocalStorage] = None, sudo_spike_threshold: int = 3) -> None:
        self.storage = storage
        self.sudo_spike_threshold = max(1, int(sudo_spike_threshold))
        self.profile: Dict[str, Any] = self._default_profile()
        if self.storage is not None:
            loaded = self.storage.load_profile()
            if loaded:
                self._merge_profile(loaded)

        self.session_command_count: int = 0
        self.session_sudo_count: int = 0
        self.recent_sudo_window: List[bool] = []
        self.last_base_command: str = ""

    @staticmethod
    def _default_profile() -> Dict[str, Any]:
        return {
            "total_commands": 0,
            "total_sudo": 0,
            "command_counts": {},
            "directory_counts": {},
            "transitions": {},
            "keystroke_baseline": {
                "samples": 0,
                "avg_keys_per_sec": 0.0,
                "avg_iki_ms": 0.0,
                "avg_correction_rate": 0.0,
            },
        }

    def _merge_profile(self, loaded: Dict[str, Any]) -> None:
        for k in ("total_commands", "total_sudo"):
            val = loaded.get(k)
            if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                self.profile[k] = val
        for k in ("command_counts", "directory_counts", "transitions"):
            mapping = loaded.get(k)
            if isinstance(mapping, dict):
                self.profile[k] = {
                    str(mk): int(mv)
                    for mk, mv in mapping.items()
                    if isinstance(mv, int) and not isinstance(mv, bool) and mv >= 0
                }
        for k in ("sessions", "last_sensitive"):
            if isinstance(loaded.get(k), dict):
                self.profile[k] = loaded[k]
        if isinstance(loaded.get("keystroke_baseline"), dict):
            self.profile["keystroke_baseline"] = loaded["keystroke_baseline"]

    def reset_baseline(self) -> None:
        """Reset stored behavior baseline and session counters."""
        self.profile = self._default_profile()
        self.session_command_count = 0
        self.session_sudo_count = 0
        self.recent_sudo_window = []
        self.last_base_command = ""
        if self.storage is not None:
            self.storage.save_profile(self.profile)

    def load_session(self, session_id: str) -> Dict[str, Any]:
        """Restore one terminal's recent history (the hook runs a new process per command)."""
        saved = self.profile.get("sessions", {}).get(session_id)
        if not isinstance(saved, dict):
            saved = {}
        self.session_command_count = int(saved.get("command_count", 0))
        self.session_sudo_count = int(saved.get("sudo_count", 0))
        self.recent_sudo_window = [bool(x) for x in saved.get("recent_sudo", [])]
        self.last_base_command = str(saved.get("last_base_command", ""))
        return saved

    def save_session(self, session_id: str, env: Optional[Dict[str, Any]] = None) -> None:
        """Store this terminal's recent history, keeping only the 20 latest terminals."""
        sessions = self.profile.setdefault("sessions", {})
        sessions.pop(session_id, None)
        sessions[session_id] = {
            "command_count": self.session_command_count,
            "sudo_count": self.session_sudo_count,
            "recent_sudo": self.recent_sudo_window,
            "last_base_command": self.last_base_command,
            "env": env or {},
        }
        for old in list(sessions)[:-20]:
            del sessions[old]
        if self.storage is not None:
            self.storage.save_profile(self.profile)

    def analyze_and_update(
        self,
        command: str,
        cwd: str = "",
        uses_sudo: bool = False,
        update_profile: bool = True,
    ) -> BehaviorAnalysis:
        """Score command against baseline profile, then update baseline statistics."""
        base_cmd = extract_base_command(command)
        self.session_command_count += 1
        if uses_sudo:
            self.session_sudo_count += 1

        total_cmds = self.profile["total_commands"]
        total_sudo = self.profile["total_sudo"]
        cmd_counts: Dict[str, int] = self.profile["command_counts"]
        dir_counts: Dict[str, int] = self.profile["directory_counts"]
        transitions: Dict[str, int] = self.profile["transitions"]

        baseline_sudo_rate = (total_sudo / total_cmds) if total_cmds > 0 else 0.0

        factors: List[str] = []
        points = 0
        is_new_cmd = False
        is_new_dir = False
        sudo_spike = False

        # Only score deviations meaningfully once a baseline exists (>= 10 historical commands)
        has_mature_baseline = total_cmds >= 10

        if base_cmd and has_mature_baseline:
            freq = cmd_counts.get(base_cmd, 0)
            if freq == 0:
                is_new_cmd = True
                points += 30
                factors.append(f"+30 unseen command in user baseline: '{base_cmd}'")
            elif freq / total_cmds < 0.02:
                points += 15
                factors.append(f"+15 rare command in user baseline: '{base_cmd}'")

        if cwd and has_mature_baseline and dir_counts:
            if cwd not in dir_counts:
                is_new_dir = True
                points += 15
                factors.append(f"+15 unfamiliar working directory: {cwd}")

        if self.last_base_command and base_cmd and has_mature_baseline:
            trans_key = f"{self.last_base_command}->{base_cmd}"
            if transitions.get(trans_key, 0) == 0:
                points += 15
                factors.append(f"+15 unusual command transition: {trans_key}")

        # Sudo spike detection: sudden burst in recent window or session vs baseline rate
        self.recent_sudo_window.append(bool(uses_sudo))
        if len(self.recent_sudo_window) > 8:
            self.recent_sudo_window.pop(0)

        if uses_sudo:
            recent_sudos = sum(1 for x in self.recent_sudo_window if x)
            session_sudo_rate = self.session_sudo_count / max(1, self.session_command_count)
            is_burst = recent_sudos >= self.sudo_spike_threshold
            is_rate_spike = (
                self.session_sudo_count >= self.sudo_spike_threshold
                and session_sudo_rate > max(0.25, baseline_sudo_rate * 2.5)
            )
            if is_burst or is_rate_spike:
                sudo_spike = True
                points += 35
                factors.append(
                    f"+35 sudo frequency spike ({recent_sudos} in last {len(self.recent_sudo_window)} cmds, "
                    f"{self.session_sudo_count} in session vs {baseline_sudo_rate * 100:.1f}% baseline)"
                )

        # Something merely new is worth noting, but is not by itself an alarm
        if not uses_sudo:
            points = min(points, 30)

        # Update baseline
        if update_profile and base_cmd:
            self.profile["total_commands"] = total_cmds + 1
            if uses_sudo:
                self.profile["total_sudo"] = total_sudo + 1
            cmd_counts[base_cmd] = cmd_counts.get(base_cmd, 0) + 1
            if cwd:
                dir_counts[cwd] = dir_counts.get(cwd, 0) + 1
            if self.last_base_command:
                tkey = f"{self.last_base_command}->{base_cmd}"
                transitions[tkey] = transitions.get(tkey, 0) + 1
            if self.storage is not None:
                self.storage.save_profile(self.profile)

        if base_cmd:
            self.last_base_command = base_cmd

        return BehaviorAnalysis(
            anomaly_score=min(100, points),
            factors=factors,
            base_command=base_cmd,
            session_sudo_count=self.session_sudo_count,
            baseline_sudo_rate=baseline_sudo_rate,
            is_new_command=is_new_cmd,
            is_new_directory=is_new_dir,
            sudo_spike=sudo_spike,
        )
