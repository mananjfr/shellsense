"""Local JSON / JSONL storage manager for ShellSense 2.0 (~/.shellsense/)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional


DEFAULT_CONFIG: Dict[str, Any] = {
    "alert_threshold": 45,
    "high_risk_threshold": 75,
    "entropy_threshold": 4.2,
    "sudo_spike_threshold": 3,
    "keystroke_anomaly_threshold": 60,
    "demo_mode": False,
    "max_events_loaded": 2000,
    "ai_enabled": True,
    "ai_backend": "auto",
    "ai_endpoint": "http://127.0.0.1:11434",
    "ai_model": "auto",
    "ai_timeout_sec": 90,
    "ai_auto_start": True,
}


def get_shellsense_dir(base_dir: Optional[str | Path] = None) -> Path:
    """Return the local ShellSense data directory, creating it if needed."""
    if base_dir is not None:
        root = Path(base_dir).expanduser()
    elif os.environ.get("SHELLSENSE_HOME"):
        root = Path(os.environ["SHELLSENSE_HOME"]).expanduser()
    else:
        root = Path.home() / ".shellsense"

    root.mkdir(parents=True, exist_ok=True)
    (root / "reports").mkdir(parents=True, exist_ok=True)
    (root / "bin").mkdir(parents=True, exist_ok=True)
    return root


class LocalStorage:
    """Manages local JSON and JSONL persistence under ~/.shellsense/."""

    def __init__(self, base_dir: Optional[str | Path] = None) -> None:
        self.root = get_shellsense_dir(base_dir)
        self.config_path = self.root / "config.json"
        self.events_path = self.root / "events.jsonl"
        self.profile_path = self.root / "profile.json"
        self.reports_dir = self.root / "reports"
        self.bin_dir = self.root / "bin"

    def load_config(self) -> Dict[str, Any]:
        """Load configuration from config.json, creating defaults if missing."""
        config = dict(DEFAULT_CONFIG)
        if self.config_path.exists():
            try:
                loaded = json.loads(self.config_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    for k, default_val in DEFAULT_CONFIG.items():
                        val = loaded.get(k, default_val)
                        if val is None:
                            continue
                        if isinstance(default_val, bool):
                            config[k] = bool(val)
                        elif isinstance(default_val, int):
                            try:
                                config[k] = max(0, int(val))
                            except (TypeError, ValueError):
                                pass
                        elif isinstance(default_val, float):
                            try:
                                fval = float(val)
                                if fval > 0:
                                    config[k] = fval
                            except (TypeError, ValueError):
                                pass
                        elif isinstance(default_val, str):
                            sval = str(val).strip()
                            if sval:
                                config[k] = sval
                        else:
                            config[k] = val
            except (json.JSONDecodeError, OSError):
                pass
        else:
            self.save_config(config)
        return config

    def save_config(self, config: Dict[str, Any]) -> None:
        """Persist configuration to config.json."""
        merged = dict(DEFAULT_CONFIG)
        merged.update(config)
        self.config_path.write_text(json.dumps(merged, indent=2), encoding="utf-8")

    def append_event(self, event: Dict[str, Any]) -> None:
        """Append a single analyzed (and already redacted) event to events.jsonl."""
        line = json.dumps(event, ensure_ascii=False)
        with self.events_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def load_events(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Load logged events from events.jsonl (optionally keeping only the newest `limit`)."""
        if not self.events_path.exists():
            return []
        events: List[Dict[str, Any]] = []
        try:
            with self.events_path.open("r", encoding="utf-8") as fh:
                for raw_line in fh:
                    raw_line = raw_line.strip()
                    if not raw_line:
                        continue
                    try:
                        item = json.loads(raw_line)
                        if isinstance(item, dict):
                            events.append(item)
                    except json.JSONDecodeError:
                        continue
        except OSError:
            return []

        if limit is not None and limit > 0 and len(events) > limit:
            return events[-limit:]
        return events

    def clear_events(self) -> None:
        """Clear all logged events."""
        if self.events_path.exists():
            self.events_path.write_text("", encoding="utf-8")

    def load_profile(self) -> Dict[str, Any]:
        """Load user baseline profile from profile.json."""
        if not self.profile_path.exists():
            return {}
        try:
            data = json.loads(self.profile_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (json.JSONDecodeError, OSError):
            return {}

    def save_profile(self, profile: Dict[str, Any]) -> None:
        """Save user baseline profile to profile.json."""
        # Write then rename, so a second terminal never reads a half-written file
        tmp = self.profile_path.with_name(f"profile.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(profile, indent=2), encoding="utf-8")
        os.replace(tmp, self.profile_path)

    def reset_profile(self) -> None:
        """Delete or reset the stored user baseline profile."""
        if self.profile_path.exists():
            self.profile_path.unlink()
