"""Local AI Security Advisor & Explainer for ShellSense 2.0.

100% local, free, and unlimited analysis of ShellSense outputs (events, risk factors,
secret leaks, environment diffs, network correlations, system impacts, behavior baseline,
keystroke dynamics, and history workflows).

Supports:
1. Local Ollama server (http://127.0.0.1:11434)
2. Local OpenAI-compatible servers (llama-server / LM Studio / LocalAI / Jan on localhost)
3. Optional in-process GGUF via llama-cpp-python (~/.shellsense/models/*.gguf)
4. Built-in zero-dependency offline Security Expert Engine (instant fallback, always available)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from core.history_workflows import HistoryAnalysis, HistoryWorkflowAnalyzer
from core.storage import LocalStorage


LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0"}
PREFERRED_LOCAL_MODELS = (
    "qwen3:0.6b",
    "qwen2.5:0.5b",
    "qwen2.5:1.5b",
    "qwen2.5-coder:1.5b",
    "qwen3:1.7b",
    "llama3.2:1b",
    "smollm2",
    "gemma2:2b",
    "qwen2.5:3b",
    "qwen2.5-coder:3b",
    "llama3.2:3b",
    "phi3",
    "mistral",
)
DEFAULT_RECOMMENDED_MODEL = "qwen2.5:1.5b"
DEFAULT_LLAMA_CPP_TARBALL = (
    "https://github.com/ggml-org/llama.cpp/releases/download/b12948/llama-b12948-bin-ubuntu-x64.tar.gz"
)
DEFAULT_GGUF_MODELS: Dict[str, Tuple[str, str]] = {
    "qwen2.5-0.5b": (
        "qwen2.5-0.5b-instruct-q4_k_m.gguf",
        "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf",
    ),
    "qwen2.5-1.5b": (
        "qwen2.5-1.5b-instruct-q4_k_m.gguf",
        "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf",
    ),
}


def find_llama_server_binary(storage_root: Optional[Path] = None) -> Optional[Path]:
    """Locate a local `llama-server` binary (PATH or ~/.shellsense/llama)."""
    which_bin = shutil.which("llama-server")
    if which_bin:
        return Path(which_bin)
    root = storage_root or (Path(os.environ.get("SHELLSENSE_HOME", "~/.shellsense")).expanduser())
    candidates = [
        root / "llama" / "llama-server",
        root / "llama" / "build" / "bin" / "llama-server",
        root / "bin" / "llama-server",
    ]
    llama_dir = root / "llama"
    if llama_dir.exists():
        for match in llama_dir.rglob("llama-server"):
            candidates.insert(0, match)
    for cand in candidates:
        if cand.exists() and cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def find_gguf_model(storage_root: Optional[Path] = None, preferred_name: str = "auto") -> Optional[Path]:
    """Locate an installed GGUF model inside ~/.shellsense/models/."""
    root = storage_root or (Path(os.environ.get("SHELLSENSE_HOME", "~/.shellsense")).expanduser())
    models_dir = root / "models"
    if not models_dir.exists():
        return None
    ggufs = sorted(p for p in models_dir.glob("*.gguf") if p.is_file() and p.stat().st_size > 1_000_000)
    if not ggufs:
        return None
    if preferred_name and preferred_name != "auto":
        for g in ggufs:
            if preferred_name.lower() in g.name.lower():
                return g
    # Prefer 1.5B/3B over 0.5B if both are present
    for pref in ("3b", "1.5b", "0.5b"):
        for g in ggufs:
            if pref in g.name.lower():
                return g
    return ggufs[0]


def ensure_llama_server_running(
    storage_root: Optional[Path] = None,
    endpoint: str = "http://127.0.0.1:8080",
    preferred_model: str = "auto",
    wait_seconds: float = 10.0,
) -> bool:
    """Start local user-space `llama-server` if binary + GGUF model exist and port 8080 is free."""
    clean_ep = endpoint.rstrip("/")
    parsed = urlparse(clean_ep)
    host = (parsed.hostname or "").lower()
    port = parsed.port or 8080
    if host not in {"127.0.0.1", "localhost"}:
        return False
    try:
        _http_json(f"{clean_ep}/v1/models", timeout=1.0)
        return True
    except Exception:
        pass

    server_bin = find_llama_server_binary(storage_root)
    gguf = find_gguf_model(storage_root, preferred_name=preferred_model)
    if server_bin is None or gguf is None:
        return False

    root = storage_root or (Path(os.environ.get("SHELLSENSE_HOME", "~/.shellsense")).expanduser())
    root.mkdir(parents=True, exist_ok=True)
    log_path = root / "llama_server.log"
    env = os.environ.copy()
    lib_dir = str(server_bin.parent)
    env["LD_LIBRARY_PATH"] = f"{lib_dir}:{env.get('LD_LIBRARY_PATH', '')}".rstrip(":")
    threads = max(2, min(16, (os.cpu_count() or 4) // 2))

    try:
        with log_path.open("a", encoding="utf-8") as log_fh:
            subprocess.Popen(
                [
                    str(server_bin),
                    "-m",
                    str(gguf),
                    "--alias",
                    gguf.stem,
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(port),
                    "-c",
                    "8192",
                    "-np",
                    "1",
                    "-t",
                    str(threads),
                ],
                stdout=log_fh,
                stderr=log_fh,
                stdin=subprocess.DEVNULL,
                env=env,
                start_new_session=True,
            )
    except OSError:
        return False

    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        try:
            _http_json(f"{clean_ep}/v1/models", timeout=1.0)
            return True
        except Exception:
            time.sleep(0.3)
    return False


def setup_local_llamacpp(
    storage_root: Optional[Path] = None,
    model_key: str = "qwen2.5-0.5b",
    log_fn: Any = print,
) -> Tuple[bool, str]:
    """Install lightweight llama.cpp CPU server (~23MB) + fast GGUF model (no sudo)."""
    root = storage_root or (Path(os.environ.get("SHELLSENSE_HOME", "~/.shellsense")).expanduser())
    root.mkdir(parents=True, exist_ok=True)
    (root / "models").mkdir(parents=True, exist_ok=True)

    server_bin = find_llama_server_binary(root)
    if server_bin is None:
        if not shutil.which("curl") or not shutil.which("tar"):
            return False, "curl and tar are required to install llama.cpp server."
        llama_dir = root / "llama"
        llama_dir.mkdir(parents=True, exist_ok=True)
        tar_path = root / "llama.tar.gz"
        log_fn(f"[ShellSense AI] Downloading lightweight llama.cpp CPU server (~23MB)...")
        dl = subprocess.run(
            ["curl", "-fL", "--progress-bar", DEFAULT_LLAMA_CPP_TARBALL, "-o", str(tar_path)],
            check=False,
        )
        if dl.returncode != 0 or not tar_path.exists():
            return False, "Failed to download llama.cpp CPU binary."
        ex = subprocess.run(["tar", "-xzf", str(tar_path), "-C", str(llama_dir)], check=False)
        tar_path.unlink(missing_ok=True)
        if ex.returncode != 0:
            return False, "Failed to extract llama.cpp archive."
        server_bin = find_llama_server_binary(root)
        if server_bin is None:
            return False, f"llama-server binary not found inside {llama_dir}."

    filename, model_url = DEFAULT_GGUF_MODELS.get(
        model_key, DEFAULT_GGUF_MODELS["qwen2.5-0.5b"]
    )
    model_path = root / "models" / filename
    if not model_path.exists() or model_path.stat().st_size < 1_000_000:
        log_fn(f"[ShellSense AI] Downloading fast local GGUF model ({filename})...")
        dl_m = subprocess.run(
            ["curl", "-fL", "--progress-bar", model_url, "-o", str(model_path)],
            check=False,
        )
        if dl_m.returncode != 0 or not model_path.exists():
            return False, f"Failed to download GGUF model {filename}."

    log_fn("[ShellSense AI] Starting local llama-server on http://127.0.0.1:8080 ...")
    if not ensure_llama_server_running(storage_root=root, wait_seconds=15.0):
        return False, f"llama-server failed to start (check {root / 'llama_server.log'})."

    return True, f"Local llama-server ready with {filename} at http://127.0.0.1:8080"


def find_ollama_binary(storage_root: Optional[Path] = None) -> Optional[Path]:
    """Locate an installed Ollama binary (system PATH or ~/.shellsense user-space)."""
    candidates: List[Path] = []
    which_bin = shutil.which("ollama")
    if which_bin:
        candidates.append(Path(which_bin))
    root = storage_root or (Path(os.environ.get("SHELLSENSE_HOME", "~/.shellsense")).expanduser())
    candidates.extend(
        [
            root / "ollama" / "bin" / "ollama",
            root / "bin" / "ollama",
            Path("/usr/local/bin/ollama"),
        ]
    )
    for cand in candidates:
        if cand.exists() and os.access(cand, os.X_OK):
            return cand
    return None


def is_default_ollama_endpoint(endpoint: str) -> bool:
    """Return True if endpoint targets the standard local Ollama port 11434."""
    parsed = urlparse((endpoint or "").strip())
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return host in {"127.0.0.1", "localhost"} and port == 11434


def ensure_ollama_running(
    storage_root: Optional[Path] = None,
    endpoint: str = "http://127.0.0.1:11434",
    wait_seconds: float = 5.0,
) -> bool:
    """Start local user-space `ollama serve` in background if installed and not yet listening."""
    clean_ep = endpoint.rstrip("/")
    if not is_default_ollama_endpoint(clean_ep):
        return False
    try:
        _http_json(f"{clean_ep}/api/tags", timeout=1.0)
        return True
    except Exception:
        pass

    ollama_bin = find_ollama_binary(storage_root)
    if ollama_bin is None:
        return False

    root = storage_root or (Path(os.environ.get("SHELLSENSE_HOME", "~/.shellsense")).expanduser())
    root.mkdir(parents=True, exist_ok=True)
    log_path = root / "ollama.log"
    env = os.environ.copy()
    env.setdefault("OLLAMA_HOST", "127.0.0.1:11434")

    try:
        with log_path.open("a", encoding="utf-8") as log_fh:
            subprocess.Popen(
                [str(ollama_bin), "serve"],
                stdout=log_fh,
                stderr=log_fh,
                stdin=subprocess.DEVNULL,
                env=env,
                start_new_session=True,
            )
    except OSError:
        return False

    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        try:
            _http_json(f"{clean_ep}/api/tags", timeout=1.0)
            return True
        except Exception:
            time.sleep(0.25)
    return False


def setup_local_ollama(
    storage_root: Optional[Path] = None,
    model: str = DEFAULT_RECOMMENDED_MODEL,
    log_fn: Any = print,
) -> Tuple[bool, str]:
    """Install Ollama in user-space (no sudo) if missing, start it, and pull `model`."""
    root = storage_root or (Path(os.environ.get("SHELLSENSE_HOME", "~/.shellsense")).expanduser())
    root.mkdir(parents=True, exist_ok=True)
    ollama_bin = find_ollama_binary(root)

    if ollama_bin is None:
        if not shutil.which("curl") or not shutil.which("tar"):
            return False, "curl and tar are required to install user-space Ollama."
        ollama_dir = root / "ollama"
        ollama_dir.mkdir(parents=True, exist_ok=True)
        archive_path = root / "ollama-linux-amd64.tar.zst"
        url = "https://ollama.com/download/ollama-linux-amd64.tar.zst"
        log_fn(f"[ShellSense AI] Downloading local Ollama binary (no sudo required) from {url}...")
        dl = subprocess.run(
            ["curl", "-fL", "--progress-bar", url, "-o", str(archive_path)],
            check=False,
        )
        if dl.returncode != 0 or not archive_path.exists():
            return False, "Failed to download Ollama Linux archive."
        log_fn(f"[ShellSense AI] Extracting Ollama into {ollama_dir}...")
        ex = subprocess.run(
            ["tar", "--zstd", "-xf", str(archive_path), "-C", str(ollama_dir)],
            check=False,
        )
        try:
            archive_path.unlink(missing_ok=True)
        except OSError:
            pass
        if ex.returncode != 0:
            return False, "Failed to extract Ollama archive (ensure `zstd` is installed)."
        ollama_bin = find_ollama_binary(root)
        if ollama_bin is None:
            return False, f"Ollama binary not found after extraction in {ollama_dir}."

    log_fn(f"[ShellSense AI] Using Ollama binary: {ollama_bin}")
    if not ensure_ollama_running(storage_root=root, wait_seconds=8.0):
        return False, f"Could not start `ollama serve` (check {root / 'ollama.log'})."

    log_fn(f"[ShellSense AI] Pulling fast local model `{model}` (100% free & unlimited offline)...")
    env = os.environ.copy()
    env.setdefault("OLLAMA_HOST", "127.0.0.1:11434")
    pull_res = subprocess.run([str(ollama_bin), "pull", model], env=env, check=False)
    if pull_res.returncode != 0:
        return False, f"`ollama pull {model}` failed."

    return True, f"Local Ollama ready with model `{model}` at http://127.0.0.1:11434"


def is_local_endpoint(endpoint: str) -> bool:
    """Strictly verify that an AI endpoint points only to localhost/loopback."""
    if not endpoint or not isinstance(endpoint, str):
        return False
    parsed = urlparse(endpoint.strip())
    if parsed.scheme not in {"http", "https"}:
        return False
    host = (parsed.hostname or "").lower()
    return host in LOCAL_HOSTS


def list_available_local_models(
    storage: Optional[LocalStorage] = None,
    probe_ollama: bool = True,
) -> Dict[str, List[str]]:
    """Return available local Ollama and GGUF models without starting servers."""
    st = storage or LocalStorage()
    gguf_dir = st.root / "models"
    gguf_models = (
        sorted(p.stem for p in gguf_dir.glob("*.gguf") if p.is_file() and p.stat().st_size > 1_000_000)
        if gguf_dir.exists()
        else []
    )
    ollama_models: List[str] = []
    if probe_ollama:
        try:
            data = _http_json("http://127.0.0.1:11434/api/tags", timeout=0.8)
            ollama_models = [
                str(m.get("name"))
                for m in (data.get("models") or [])
                if isinstance(m, dict) and m.get("name")
            ]
        except Exception:
            ollama_models = []
    return {"ollama": ollama_models, "gguf": gguf_models}


def apply_model_selection(
    storage: LocalStorage,
    target: str,
    ollama_models: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Update and save config.json for the selected local AI model target."""
    clean_target = (target or "auto").strip()
    cfg = storage.load_config()
    avail = list_available_local_models(storage=storage, probe_ollama=ollama_models is None)
    ol_list = ollama_models if ollama_models is not None else avail["ollama"]
    gguf_set = set(avail["gguf"])

    lower = clean_target.lower()
    if lower == "auto":
        cfg["ai_backend"] = "auto"
        cfg["ai_endpoint"] = "http://127.0.0.1:11434"
        cfg["ai_model"] = "auto"
    elif lower == "builtin":
        cfg["ai_backend"] = "builtin"
        cfg["ai_model"] = "auto"
    elif clean_target in ol_list or ":" in clean_target:
        cfg["ai_backend"] = "ollama"
        cfg["ai_endpoint"] = "http://127.0.0.1:11434"
        cfg["ai_model"] = clean_target
    elif (clean_target[:-5] if clean_target.endswith(".gguf") else clean_target) in gguf_set or clean_target.endswith(".gguf"):
        gguf_name = clean_target[:-5] if clean_target.endswith(".gguf") else clean_target
        cfg["ai_backend"] = "openai_local"
        cfg["ai_endpoint"] = "http://127.0.0.1:8080"
        cfg["ai_model"] = gguf_name
    else:
        cfg["ai_model"] = clean_target

    storage.save_config(cfg)
    return cfg


@dataclass
class AIStatus:
    """Current availability and configuration of local AI backends."""

    active_backend: str  # "ollama", "openai_local", "llamacpp", "builtin"
    generative_llm_available: bool
    endpoint: str
    selected_model: str
    available_models: List[str] = field(default_factory=list)
    message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "active_backend": self.active_backend,
            "generative_llm_available": self.generative_llm_available,
            "endpoint": self.endpoint,
            "selected_model": self.selected_model,
            "available_models": self.available_models,
            "message": self.message,
        }


@dataclass
class AIInsight:
    """Structured explanation, guidance, and actionable tips produced by the local AI."""

    title: str
    backend_used: str
    model_used: str
    summary: str
    explanations: List[str] = field(default_factory=list)
    attack_chains: List[str] = field(default_factory=list)
    tips_and_guide: List[str] = field(default_factory=list)
    raw_response: str = ""
    used_fallback: bool = False
    status_note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "backend_used": self.backend_used,
            "model_used": self.model_used,
            "summary": self.summary,
            "explanations": self.explanations,
            "attack_chains": self.attack_chains,
            "tips_and_guide": self.tips_and_guide,
            "raw_response": self.raw_response,
            "used_fallback": self.used_fallback,
            "status_note": self.status_note,
        }

    def format_markdown(self) -> str:
        """Render the insight into clean, concise markdown text for CLI or logs."""
        parts: List[str] = [f"# {self.title}", f"_Engine: {self.backend_used} ({self.model_used})_"]
        if self.raw_response:
            if self.summary:
                parts.append(f"**Quick Snapshot:** {self.summary}")
            parts.append(self.raw_response)
            return "\n\n".join(parts)

        if self.status_note:
            parts.append(self.status_note)
        if self.summary:
            parts.append(f"## Overview\n{self.summary}")
        if self.attack_chains:
            parts.append(
                "## Correlated Patterns & Attack Chains\n"
                + "\n".join(f"- {item}" for item in self.attack_chains)
            )
        if self.explanations:
            parts.append(
                "## What ShellSense Found (Explained)\n"
                + "\n".join(f"- {item}" for item in self.explanations)
            )
        if self.tips_and_guide:
            parts.append(
                "## Actionable Tips & Remediation Guide\n"
                + "\n".join(f"{idx}. {tip}" for idx, tip in enumerate(self.tips_and_guide, 1))
            )
        return "\n\n".join(parts)


def _http_json(
    url: str,
    payload: Optional[Dict[str, Any]] = None,
    timeout: float = 2.0,
) -> Dict[str, Any]:
    """Perform a localhost-only HTTP JSON GET or POST using Python stdlib."""
    if not is_local_endpoint(url):
        raise ValueError(f"Refused non-local AI endpoint for privacy: {url}")

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        parsed = json.loads(body) if body.strip() else {}
        return parsed if isinstance(parsed, dict) else {"data": parsed}


def _pick_preferred_model(models: List[str], requested: str = "auto") -> str:
    """Choose the requested local model if present, else pick the best lightweight match."""
    if not models:
        return requested if requested and requested != "auto" else DEFAULT_RECOMMENDED_MODEL
    if requested and requested != "auto":
        if requested in models:
            return requested
        for m in models:
            if m.startswith(requested):
                return m
        return requested
    for pref in PREFERRED_LOCAL_MODELS:
        for m in models:
            if m == pref or m.startswith(pref):
                return m
    return models[0]


def _is_paste_burst(ks_d: Any) -> bool:
    """Detect paste/script-burst cadence from KeystrokeDynamicsAnalyzer output."""
    if not isinstance(ks_d, dict) or not ks_d.get("has_data"):
        return False
    if ks_d.get("is_paste_burst"):
        return True
    if any("paste" in str(f).lower() for f in (ks_d.get("factors") or [])):
        return True
    return (
        float(ks_d.get("keys_per_sec", 0) or 0) > 25.0
        and int(ks_d.get("anomaly_score", 0) or 0) >= 30
    )


def quick_tip_for_event(event: Dict[str, Any]) -> str:
    """Return a concise single-line guidance tip for any ShellSense event."""
    if not isinstance(event, dict) or not event:
        return "No event selected."

    red = event.get("redaction") or {}
    env_a = event.get("env_analysis") or {}
    net_a = event.get("network_analysis") or {}
    risk_d = event.get("risk_details") or {}
    sys_i = event.get("system_impact") or {}
    ks_d = event.get("keystroke_dynamics") or {}
    beh_a = event.get("behavior_analysis") or {}

    if red.get("has_leak"):
        return (
            "Secret exposed in shell command/env! Revoke & rotate the credential, clear shell "
            "history if needed, and pass secrets via files (chmod 600) or stdin instead of CLI args."
        )
    if env_a.get("ld_injection_detected"):
        return (
            "Shared library injection (LD_PRELOAD/LD_LIBRARY_PATH) detected. Run `unset LD_PRELOAD "
            "LD_LIBRARY_PATH` and inspect ~/.bashrc and /etc/ld.so.preload."
        )
    if env_a.get("path_hijack_detected"):
        return (
            "Unsafe PATH directory (/tmp or .) can shadow system commands. Restore a clean PATH "
            "and verify binary resolution with `which -a <cmd>`."
        )
    if risk_d.get("is_remote_exec") or net_a.get("pipe_to_shell"):
        return (
            "Never pipe remote URLs straight into bash. Download first (`curl -sSL URL -o script.sh`), "
            "read the code, verify checksums, then run."
        )
    if risk_d.get("has_payload_obfuscation"):
        return (
            "Encoded/obfuscated execution hides intent. Decode to stdout only (`base64 -d`) and "
            "inspect contents before ever passing to a shell."
        )
    if net_a.get("post_sensitive_access") or (net_a.get("raw_ip_destination") and net_a.get("non_standard_port")):
        return (
            "Suspicious outbound connection to raw IP/unusual port (possibly after reading sensitive files). "
            "Verify active sockets with `ss -tunap` and block unauthorized peers."
        )
    if "account_change" in (sys_i.get("impacts") or []):
        return (
            "Local user/sudoers modification detected. Audit `/etc/passwd`, `getent group sudo`, "
            "and `/etc/sudoers.d/` to verify authorization."
        )
    if "sshd_surface" in (sys_i.get("impacts") or []) or "service_lifecycle" in (sys_i.get("impacts") or []):
        return (
            "System service or SSH daemon touched. Check `systemctl status` and `sshd -t` / "
            "`journalctl -xeu sshd` to confirm intended configuration."
        )
    if any("chmod" in str(f).lower() or "rm -rf" in str(f).lower() for f in (event.get("factors") or [])):
        return (
            "High-impact permission/deletion command. Avoid 777 permissions (use 755/644) and "
            "double-check target paths before recursive operations."
        )
    if _is_paste_burst(ks_d):
        return (
            "Paste-burst cadence detected (rapid input with zero corrections). Always inspect "
            "pasted commands carefully before pressing Enter."
        )
    if beh_a.get("sudo_spike"):
        return (
            "Elevated sudo frequency vs your baseline. Verify each privileged step and prefer "
            "least-privilege commands."
        )
    exit_code = event.get("exit_code", 0)
    if isinstance(exit_code, int) and exit_code != 0:
        return f"Command exited with code {exit_code}. Re-run with `--help` or check permissions/paths."
    return "Normal baseline command. No immediate security action needed."


class LocalAIAdvisor:
    """Privacy-first, 100% local AI interpreter and guide for all ShellSense telemetry."""

    def __init__(
        self,
        storage: Optional[LocalStorage] = None,
        config: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.storage = storage or LocalStorage()
        self.config = dict(config) if config is not None else self.storage.load_config()
        self.history_analyzer = HistoryWorkflowAnalyzer()

    def reload_config(self) -> None:
        """Reload configuration from storage."""
        self.config = self.storage.load_config()

    @property
    def models_dir(self) -> Path:
        path = self.storage.root / "models"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def _endpoint(self) -> str:
        return str(self.config.get("ai_endpoint") or "http://127.0.0.1:11434").rstrip("/")

    def _requested_backend(self) -> str:
        return str(self.config.get("ai_backend") or "auto").lower().strip()

    def _requested_model(self) -> str:
        return str(self.config.get("ai_model") or "auto").strip()

    def _timeout(self) -> float:
        try:
            return max(3.0, float(self.config.get("ai_timeout_sec", 45)))
        except (TypeError, ValueError):
            return 45.0

    def _probe_ollama(self, endpoint: str) -> Optional[List[str]]:
        if not is_local_endpoint(endpoint):
            return None
        try:
            data = _http_json(f"{endpoint}/api/tags", timeout=1.5)
            raw_models = data.get("models") or []
            names = [
                str(m.get("name"))
                for m in raw_models
                if isinstance(m, dict) and m.get("name")
            ]
            return names
        except Exception:
            return None

    def _probe_openai_local(self, endpoint: str) -> Optional[List[str]]:
        if not is_local_endpoint(endpoint):
            return None
        for suffix in ("/v1/models", "/models"):
            try:
                data = _http_json(f"{endpoint}{suffix}", timeout=1.5)
                items = data.get("data") or []
                names = [
                    str(m.get("id"))
                    for m in items
                    if isinstance(m, dict) and m.get("id")
                ]
                return names
            except Exception:
                continue
        return None

    def _find_local_gguf(self) -> Optional[Path]:
        try:
            import llama_cpp  # noqa: F401
        except ImportError:
            return None
        ggufs = sorted(self.models_dir.glob("*.gguf"))
        return ggufs[0] if ggufs else None

    def detect_status(self, auto_start: Optional[bool] = None) -> AIStatus:
        """Detect which local AI backend and models are currently available."""
        if not bool(self.config.get("ai_enabled", True)):
            return AIStatus(
                active_backend="disabled",
                generative_llm_available=False,
                endpoint=self._endpoint(),
                selected_model="none",
                message="Local AI Advisor is disabled in config.json.",
            )

        req_backend = self._requested_backend()
        endpoint = self._endpoint()
        req_model = self._requested_model()
        should_auto_start = (
            bool(self.config.get("ai_auto_start", True)) if auto_start is None else auto_start
        )

        if req_backend == "builtin":
            return AIStatus(
                active_backend="builtin",
                generative_llm_available=False,
                endpoint="in-process",
                selected_model="ShellSense-Local-Expert-v2",
                message="Using built-in zero-dependency offline security analyzer.",
            )

        if not is_local_endpoint(endpoint) and req_backend in {"auto", "ollama", "openai_local"}:
            return AIStatus(
                active_backend="builtin",
                generative_llm_available=False,
                endpoint=endpoint,
                selected_model="ShellSense-Local-Expert-v2",
                message=(
                    f"Blocked non-local endpoint '{endpoint}' for privacy. "
                    "Using built-in offline analyzer."
                ),
            )

        if req_backend in {"auto", "ollama"}:
            ollama_models = self._probe_ollama(endpoint)
            if ollama_models is None and should_auto_start and is_default_ollama_endpoint(endpoint):
                if ensure_ollama_running(storage_root=self.storage.root, endpoint=endpoint):
                    ollama_models = self._probe_ollama(endpoint)
            if ollama_models is not None:
                chosen = _pick_preferred_model(ollama_models, req_model)
                if ollama_models:
                    return AIStatus(
                        active_backend="ollama",
                        generative_llm_available=True,
                        endpoint=endpoint,
                        selected_model=chosen,
                        available_models=ollama_models,
                        message=f"Local Ollama connected ({len(ollama_models)} model(s) installed).",
                    )
                return AIStatus(
                    active_backend="builtin",
                    generative_llm_available=False,
                    endpoint=endpoint,
                    selected_model="ShellSense-Local-Expert-v2",
                    available_models=[],
                    message=(
                        "Ollama is running at localhost, but no model is pulled yet. "
                        f"Run `ollama pull {DEFAULT_RECOMMENDED_MODEL}` (or `shellsense --setup-ai`)."
                    ),
                )

        if req_backend in {"auto", "openai_local"}:
            probe_urls = [endpoint]
            if req_backend == "auto" and endpoint == "http://127.0.0.1:11434":
                probe_urls.extend(["http://127.0.0.1:8080", "http://127.0.0.1:1234"])
            for cand in probe_urls:
                oai_models = self._probe_openai_local(cand)
                if (
                    oai_models is None
                    and should_auto_start
                    and cand == "http://127.0.0.1:8080"
                    and ensure_llama_server_running(
                        storage_root=self.storage.root,
                        endpoint=cand,
                        preferred_model=req_model,
                    )
                ):
                    oai_models = self._probe_openai_local(cand)
                if oai_models is not None:
                    chosen = _pick_preferred_model(oai_models, req_model)
                    return AIStatus(
                        active_backend="openai_local",
                        generative_llm_available=True,
                        endpoint=cand,
                        selected_model=chosen,
                        available_models=oai_models,
                        message=f"Local LLM server connected at {cand}.",
                    )

        if req_backend in {"auto", "llamacpp"}:
            gguf = self._find_local_gguf()
            if gguf is not None:
                return AIStatus(
                    active_backend="llamacpp",
                    generative_llm_available=True,
                    endpoint=str(gguf),
                    selected_model=gguf.name,
                    available_models=[gguf.name],
                    message=f"In-process GGUF model ready: {gguf.name}",
                )

        return AIStatus(
            active_backend="builtin",
            generative_llm_available=False,
            endpoint=endpoint,
            selected_model="ShellSense-Local-Expert-v2",
            message=(
                "Built-in offline analyzer active (100% local, instant). "
                "Optional: run `shellsense --setup-ai` to enable generative local LLM."
            ),
        )

    def build_full_context_digest(
        self,
        events: Optional[List[Dict[str, Any]]] = None,
        profile: Optional[Dict[str, Any]] = None,
        history_analysis: Optional[HistoryAnalysis] = None,
        max_events_detail: int = 18,
    ) -> Dict[str, Any]:
        """Compile a compact, redacted, complete snapshot of all ShellSense telemetry."""
        evs = events if events is not None else self.storage.load_events(limit=500)
        prof = profile if profile is not None else self.storage.load_profile()
        hist = history_analysis or self.history_analyzer.analyze(events=evs)

        total = len(evs)
        alerts = [e for e in evs if e.get("is_alert")]
        leaks = [e for e in evs if (e.get("redaction") or {}).get("has_leak")]
        net_evs = [e for e in evs if (e.get("network_analysis") or {}).get("connections")]
        risks = [int((e.get("scores") or {}).get("overall_risk", 0) or 0) for e in evs]
        sev_counts = Counter(str(e.get("severity") or "LOW").upper() for e in evs)

        # Pick highest-risk events plus most recent events without duplicates
        sorted_by_risk = sorted(
            enumerate(evs),
            key=lambda pair: int((pair[1].get("scores") or {}).get("overall_risk", 0) or 0),
            reverse=True,
        )
        chosen_indices: List[int] = []
        seen_idx: set[int] = set()
        for idx, _ in sorted_by_risk[:max_events_detail]:
            seen_idx.add(idx)
            chosen_indices.append(idx)
        for idx in range(max(0, total - 6), total):
            if idx not in seen_idx:
                seen_idx.add(idx)
                chosen_indices.append(idx)
        chosen_indices.sort()

        notable_events: List[Dict[str, Any]] = []
        for idx in chosen_indices:
            ev = evs[idx]
            scores = ev.get("scores") or {}
            notable_events.append(
                {
                    "timestamp": ev.get("timestamp", ""),
                    "command": ev.get("command", ""),
                    "cwd": ev.get("cwd", ""),
                    "exit_code": ev.get("exit_code", 0),
                    "overall_risk": int(scores.get("overall_risk", 0) or 0),
                    "severity": ev.get("severity", "LOW"),
                    "alert_title": ev.get("alert_title"),
                    "scores": scores,
                    "factors": ev.get("factors") or [],
                    "network": (ev.get("network_analysis") or {}).get("connections") or [],
                    "env_diffs": (ev.get("env_analysis") or {}).get("diffs") or [],
                    "system_impacts": (ev.get("system_impact") or {}).get("impacts") or [],
                    "keystroke_paste_burst": _is_paste_burst(
                        ev.get("keystroke_dynamics")
                    ),
                }
            )

        env_diffs_all: List[Dict[str, Any]] = []
        network_conns_all: List[Dict[str, Any]] = []
        leak_findings_all: List[Dict[str, Any]] = []
        for ev in evs:
            for d in (ev.get("env_analysis") or {}).get("diffs") or []:
                env_diffs_all.append(
                    {
                        "timestamp": ev.get("timestamp", ""),
                        "variable": d.get("variable"),
                        "new_value": d.get("new_value"),
                        "reason": d.get("reason"),
                    }
                )
            for c in (ev.get("network_analysis") or {}).get("connections") or []:
                network_conns_all.append(
                    {
                        "timestamp": ev.get("timestamp", ""),
                        "command": ev.get("command", ""),
                        "domain": c.get("domain"),
                        "ip": c.get("ip"),
                        "port": c.get("port"),
                        "protocol": c.get("protocol"),
                    }
                )
            for f in (ev.get("redaction") or {}).get("findings") or []:
                leak_findings_all.append(
                    {
                        "timestamp": ev.get("timestamp", ""),
                        "command": ev.get("command", ""),
                        "leak_type": f.get("leak_type"),
                        "description": f.get("description"),
                        "entropy": f.get("entropy"),
                    }
                )

        total_prof_cmds = int(prof.get("total_commands", 0) or 0)
        total_prof_sudo = int(prof.get("total_sudo", 0) or 0)
        baseline_sudo_pct = round((total_prof_sudo / total_prof_cmds) * 100.0, 1) if total_prof_cmds else 0.0
        session_sudo_cnt = sum(1 for e in evs if (e.get("risk_details") or {}).get("uses_sudo"))
        session_sudo_pct = round((session_sudo_cnt / total) * 100.0, 1) if total else 0.0

        return {
            "summary": {
                "total_events": total,
                "alerts_count": len(alerts),
                "secret_leaks_count": len(leaks),
                "network_events_count": len(net_evs),
                "max_risk": max(risks) if risks else 0,
                "avg_risk": round(sum(risks) / total, 1) if total else 0.0,
                "severity_counts": dict(sev_counts),
            },
            "behavior_profile": {
                "baseline_total_commands": total_prof_cmds,
                "baseline_sudo_rate_pct": baseline_sudo_pct,
                "session_sudo_count": session_sudo_cnt,
                "session_sudo_rate_pct": session_sudo_pct,
                "keystroke_baseline": prof.get("keystroke_baseline") or {},
            },
            "secret_leaks": leak_findings_all[:20],
            "env_diffs": env_diffs_all[:20],
            "network_connections": network_conns_all[:20],
            "notable_events": notable_events,
            "history_workflows": {
                "top_base_commands": hist.top_base_commands[:10],
                "failed_commands": hist.failed_commands[-10:],
                "workflow_suggestions": [w.to_dict() for w in hist.workflows[:6]],
            },
        }

    def format_llm_digest(self, digest: Dict[str, Any], max_chars: int = 6500) -> str:
        """Format full telemetry digest into a compact, token-efficient summary for local LLMs."""
        s = digest.get("summary") or {}
        beh = digest.get("behavior_profile") or {}
        hist = digest.get("history_workflows") or {}

        lines: List[str] = [
            f"SUMMARY: events={s.get('total_events', 0)}, alerts={s.get('alerts_count', 0)}, "
            f"secret_leaks={s.get('secret_leaks_count', 0)}, net_events={s.get('network_events_count', 0)}, "
            f"max_risk={s.get('max_risk', 0)}/100, avg_risk={s.get('avg_risk', 0)}, "
            f"severities={s.get('severity_counts', {})}",
            f"BEHAVIOR: baseline_cmds={beh.get('baseline_total_commands', 0)}, "
            f"baseline_sudo={beh.get('baseline_sudo_rate_pct', 0)}%, "
            f"session_sudo={beh.get('session_sudo_count', 0)} ({beh.get('session_sudo_rate_pct', 0)}%), "
            f"ks_baseline={beh.get('keystroke_baseline', {})}",
        ]

        leaks = digest.get("secret_leaks") or []
        if leaks:
            lines.append("SECRET_LEAKS:")
            for lk in leaks[:8]:
                lines.append(f"  - [{lk.get('leak_type')}] {lk.get('description')} | cmd: {lk.get('command')}")

        diffs = digest.get("env_diffs") or []
        if diffs:
            lines.append("ENV_DIFFS:")
            for df in diffs[:8]:
                lines.append(f"  - {df.get('variable')}: {df.get('reason')} -> {df.get('new_value')}")

        conns = digest.get("network_connections") or []
        if conns:
            lines.append("NETWORK_CONNECTIONS:")
            for nc in conns[:8]:
                lines.append(
                    f"  - {nc.get('domain') or nc.get('ip')}:{nc.get('port')}/{nc.get('protocol')} "
                    f"| cmd: {nc.get('command')}"
                )

        notable = sorted(
            digest.get("notable_events") or [],
            key=lambda e: int(e.get("overall_risk", 0) or 0),
            reverse=True,
        )
        if notable:
            lines.append("TOP_EVENTS:")
            for ev in notable[:10]:
                facs = "; ".join(str(f) for f in (ev.get("factors") or [])[:4])
                pb = " [PASTE_BURST]" if ev.get("keystroke_paste_burst") else ""
                lines.append(
                    f"  - [{ev.get('overall_risk')}/100 {ev.get('severity')} {ev.get('alert_title') or ''}]"
                    f"{pb} `{ev.get('command')}` (cwd={ev.get('cwd')}, exit={ev.get('exit_code')}) -> {facs}"
                )

        if hist.get("top_base_commands"):
            lines.append(f"TOP_COMMANDS: {hist['top_base_commands'][:8]}")
        if hist.get("failed_commands"):
            fails = [f"{fc.get('command')} (exit {fc.get('exit_code')})" for fc in hist["failed_commands"][-5:]]
            lines.append(f"FAILED_COMMANDS: {fails}")
        if hist.get("workflow_suggestions"):
            wfs = [f"{w.get('suggested_name')} ({w.get('occurrences')}x: {' && '.join(w.get('sequence', []))})" for w in hist["workflow_suggestions"][:4]]
            lines.append(f"WORKFLOWS: {wfs}")

        text = "\n".join(lines)
        return text[:max_chars]

    def _call_local_llm(
        self,
        status: AIStatus,
        system_prompt: str,
        user_prompt: str,
    ) -> Optional[str]:
        """Invoke the detected local LLM backend. Returns None on failure."""
        timeout = self._timeout()
        self._last_llm_error = ""
        try:
            if status.active_backend == "ollama":
                payload: Dict[str, Any] = {
                    "model": status.selected_model,
                    "stream": False,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    "options": {"temperature": 0.2, "num_predict": 240, "repeat_penalty": 1.15},
                }
                if "qwen3" in status.selected_model.lower():
                    payload["think"] = False
                try:
                    res = _http_json(
                        f"{status.endpoint}/api/chat",
                        payload=payload,
                        timeout=timeout,
                    )
                except urllib.error.HTTPError as exc:
                    if exc.code == 400 and "think" in payload:
                        payload.pop("think", None)
                        res = _http_json(
                            f"{status.endpoint}/api/chat",
                            payload=payload,
                            timeout=timeout,
                        )
                    else:
                        raise
                msg = res.get("message")
                if isinstance(msg, dict) and msg.get("content"):
                    return str(msg["content"]).strip()
                if res.get("response"):
                    return str(res["response"]).strip()
                return None

            if status.active_backend == "openai_local":
                url = (
                    f"{status.endpoint}/chat/completions"
                    if status.endpoint.endswith("/v1")
                    else f"{status.endpoint}/v1/chat/completions"
                )
                res = _http_json(
                    url,
                    payload={
                        "model": status.selected_model,
                        "temperature": 0.2,
                        "max_tokens": 240,
                        "repeat_penalty": 1.15,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                    },
                    timeout=timeout,
                )
                choices = res.get("choices") or []
                if choices and isinstance(choices[0], dict):
                    message = choices[0].get("message") or {}
                    if isinstance(message, dict) and message.get("content"):
                        return str(message["content"]).strip()
                return None

            if status.active_backend == "llamacpp":
                from llama_cpp import Llama

                llm = Llama(model_path=status.endpoint, n_ctx=4096, verbose=False)
                out = llm.create_chat_completion(
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    temperature=0.2,
                    max_tokens=700,
                )
                choices = out.get("choices") or []
                if choices:
                    content = (choices[0].get("message") or {}).get("content")
                    if content:
                        return str(content).strip()
                return None
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:180]
            except Exception:
                pass
            self._last_llm_error = f"LLM HTTP {exc.code}: {err_body}"
            return None
        except (OSError, ValueError, urllib.error.URLError, json.JSONDecodeError, Exception) as exc:
            self._last_llm_error = f"LLM error: {exc}"
            return None
        return None

    # ------------------------------------------------------------------
    # Built-in Zero-Dependency Offline Synthesis & Guidance Methods
    # ------------------------------------------------------------------
    def _synthesize_attack_chains(self, evs: List[Dict[str, Any]]) -> List[str]:
        chains: List[str] = []
        if not evs:
            return chains

        has_sensitive_read = any(
            (e.get("risk_details") or {}).get("sensitive_paths_hit") for e in evs
        )
        has_post_sensitive_net = any(
            (e.get("network_analysis") or {}).get("post_sensitive_access") for e in evs
        )
        has_raw_ip_net = any(
            (e.get("network_analysis") or {}).get("raw_ip_destination") for e in evs
        )
        if has_post_sensitive_net or (has_sensitive_read and has_raw_ip_net):
            chains.append(
                "Recon -> Potential Exfiltration Chain: Sensitive file/directory access "
                "(e.g., /etc/passwd, ~/.ssh) was followed by outbound network activity to a "
                "raw IP or non-standard port."
            )

        has_remote_exec = any(
            (e.get("risk_details") or {}).get("is_remote_exec")
            or (e.get("network_analysis") or {}).get("pipe_to_shell")
            for e in evs
        )
        has_obf = any(
            (e.get("risk_details") or {}).get("has_payload_obfuscation") for e in evs
        )
        has_paste = any(_is_paste_burst(e.get("keystroke_dynamics")) for e in evs)
        if (has_remote_exec or has_obf) and has_paste:
            chains.append(
                "Paste-Burst + Unverified Execution: Remote pipe-to-shell or base64-decoded "
                "payload was entered at paste-burst speed (0 corrections) — high risk of "
                "unreviewed script or clipboard-hijack execution."
            )

        has_ld = any((e.get("env_analysis") or {}).get("ld_injection_detected") for e in evs)
        has_path = any((e.get("env_analysis") or {}).get("path_hijack_detected") for e in evs)
        if has_ld or has_path:
            chains.append(
                "Execution Environment Hijacking: Modified LD_PRELOAD/LD_LIBRARY_PATH or "
                "unsafe PATH (/tmp/.) can intercept normal commands or inject malicious shared libraries."
            )

        has_priv_change = any(
            "account_change" in ((e.get("system_impact") or {}).get("impacts") or [])
            or "sshd_surface" in ((e.get("system_impact") or {}).get("impacts") or [])
            for e in evs
        )
        has_sudo_spike = any((e.get("behavior_analysis") or {}).get("sudo_spike") for e in evs)
        if has_priv_change and has_sudo_spike:
            chains.append(
                "Privilege Escalation & Persistence Surface: A sudden sudo spike occurred alongside "
                "local account/sudoers or SSH daemon changes."
            )

        return chains

    def _builtin_session_insight(
        self,
        digest: Dict[str, Any],
        events: List[Dict[str, Any]],
        history_analysis: HistoryAnalysis,
    ) -> AIInsight:
        s = digest["summary"]
        total = s["total_events"]
        if total == 0:
            return AIInsight(
                title="ShellSense Local AI Briefing",
                backend_used="builtin",
                model_used="ShellSense-Local-Expert-v2",
                summary="No shell events are logged yet. Run `shellsense --demo` or source `hooks/shellsense_hook.sh` in Bash to start capturing telemetry.",
                tips_and_guide=[
                    "Press `d` in the TUI (or run `shellsense --demo`) to replay safe simulated security scenarios.",
                    "Add `source hooks/shellsense_hook.sh` to ~/.bashrc for real-time local monitoring.",
                ],
            )

        sev = s["severity_counts"]
        crit = sev.get("CRITICAL", 0)
        high = sev.get("HIGH", 0)
        med = sev.get("MEDIUM", 0)
        low = sev.get("LOW", 0)

        if crit > 0 or s["secret_leaks_count"] > 0:
            posture = "HIGH / CRITICAL ATTENTION REQUIRED"
        elif high > 0:
            posture = "ELEVATED RISK — REVIEW FLAGGED EVENTS"
        elif med > 0:
            posture = "MODERATE ACTIVITY — MINOR ANOMALIES"
        else:
            posture = "HEALTHY / NORMAL BASELINE"

        summary = (
            f"Posture: {posture}. Analyzed {total} terminal events: "
            f"{s['alerts_count']} alerts, {s['secret_leaks_count']} secret leaks redacted, "
            f"{s['network_events_count']} network correlations. "
            f"Peak risk is {s['max_risk']}/100 (avg {s['avg_risk']}/100). "
            f"Severity breakdown: CRITICAL={crit}, HIGH={high}, MEDIUM={med}, LOW={low}."
        )

        chains = self._synthesize_attack_chains(events)

        explanations: List[str] = []
        top_flagged = sorted(
            [e for e in events if e.get("is_alert") or int((e.get("scores") or {}).get("overall_risk", 0)) >= 45],
            key=lambda e: int((e.get("scores") or {}).get("overall_risk", 0)),
            reverse=True,
        )[:6]
        for ev in top_flagged:
            sc = int((ev.get("scores") or {}).get("overall_risk", 0))
            title = ev.get("alert_title") or ev.get("severity", "ALERT")
            cmd = str(ev.get("command", ""))[:80]
            facs = "; ".join((ev.get("factors") or [])[:3])
            explanations.append(f"[{sc}/100 {title}] `{cmd}` — {facs}")

        beh = digest["behavior_profile"]
        if beh["session_sudo_count"] > 0:
            explanations.append(
                f"Privilege usage: {beh['session_sudo_count']} sudo command(s) in session "
                f"({beh['session_sudo_rate_pct']}% vs {beh['baseline_sudo_rate_pct']}% baseline)."
            )

        if history_analysis.failed_commands:
            explanations.append(
                f"Reliability: {len(history_analysis.failed_commands)} failed command(s) logged "
                f"(latest: `{history_analysis.failed_commands[-1]['command']}` -> exit {history_analysis.failed_commands[-1]['exit_code']})."
            )

        tips = self._build_prioritized_tips(events, history_analysis)
        return AIInsight(
            title="ShellSense Full Session AI Briefing",
            backend_used="builtin",
            model_used="ShellSense-Local-Expert-v2",
            summary=summary,
            explanations=explanations,
            attack_chains=chains,
            tips_and_guide=tips,
        )

    def _build_prioritized_tips(
        self,
        events: List[Dict[str, Any]],
        history_analysis: HistoryAnalysis,
    ) -> List[str]:
        tips: List[str] = []

        if any((e.get("redaction") or {}).get("has_leak") for e in events):
            tips.append(
                "[Secrets] Rotate/revoke any tokens, passwords, or keys flagged by Secret Redactor "
                "(GitHub `ghp_`, AWS `AKIA`, API keys, Bearer tokens). Prefer `.env` files (`chmod 600`) "
                "or `--token-file` / stdin instead of CLI arguments so secrets stay out of `ps` and `~/.bash_history`."
            )
        if any((e.get("env_analysis") or {}).get("ld_injection_detected") for e in events):
            tips.append(
                "[Env Injection] Clear injected library paths (`unset LD_PRELOAD LD_LIBRARY_PATH`), "
                "audit `~/.bashrc`, `~/.profile`, and `/etc/ld.so.preload`, and verify any shared object under `/tmp`."
            )
        if any((e.get("env_analysis") or {}).get("path_hijack_detected") for e in events):
            tips.append(
                "[PATH Hygiene] Remove writable directories (`/tmp`, `/var/tmp`, `.`) from `PATH`. "
                "Verify system binaries resolve cleanly via `which -a ls sudo ssh`."
            )
        if any(
            (e.get("risk_details") or {}).get("is_remote_exec")
            or (e.get("risk_details") or {}).get("has_payload_obfuscation")
            for e in events
        ):
            tips.append(
                "[Safe Execution] Replace `curl ... | bash` or `base64 -d | bash` with two-step "
                "inspection: download to a file, inspect the script contents and SHA-256 checksum, then execute."
            )
        if any(
            (e.get("network_analysis") or {}).get("raw_ip_destination")
            or (e.get("network_analysis") or {}).get("post_sensitive_access")
            for e in events
        ):
            tips.append(
                "[Network Audit] Inspect active connections (`ss -tunap`), check outbound firewall rules "
                "(`sudo ufw status verbose`), and confirm whether file transfers after reading `/etc/passwd` "
                "or `~/.ssh` were authorized."
            )
        if any(
            "account_change" in ((e.get("system_impact") or {}).get("impacts") or [])
            or "sshd_surface" in ((e.get("system_impact") or {}).get("impacts") or [])
            for e in events
        ):
            tips.append(
                "[System & SSH Hardening] Verify authorized sudo users (`getent group sudo`), review "
                "`/etc/ssh/sshd_config` (`sshd -t`), and check `journalctl -xeu sshd`."
            )
        if any(
            "chmod" in str(e.get("command", "")).lower() and "777" in str(e.get("command", ""))
            for e in events
        ):
            tips.append(
                "[Least Privilege Permissions] Never apply `chmod -R 777` (especially on `/etc`). "
                "Restore restrictive permissions (`755` for dirs, `644` for configs, `600` for keys)."
            )
        if any(_is_paste_burst(e.get("keystroke_dynamics")) for e in events):
            tips.append(
                "[Paste Safety] Several risky commands were entered as instant paste bursts. Enable "
                "bracketed paste in your terminal and review pasted lines before running."
            )
        if history_analysis.workflows:
            names = ", ".join(w.suggested_name for w in history_analysis.workflows[:4])
            tips.append(
                f"[Workflow Productivity] ShellSense detected repeated command sequences that can be "
                f"simplified into shell aliases/functions ({names}) — see Tab 5 (History & Workflows)."
            )
        if history_analysis.failed_commands:
            tips.append(
                f"[Troubleshooting] {len(history_analysis.failed_commands)} command(s) returned non-zero "
                "exit codes. Check stderr/exit codes in Tab 5 to fix broken paths or permission issues."
            )
        if not tips:
            tips.append(
                "[Good Posture] No high-risk issues detected. Keep ShellSense running via `hooks/shellsense_hook.sh` "
                "and export periodic HTML reports (`shellsense --export`) for audit trails."
            )
        return tips

    def _builtin_explain_event(self, event: Dict[str, Any]) -> AIInsight:
        if not event:
            return AIInsight(
                title="Event Explanation",
                backend_used="builtin",
                model_used="ShellSense-Local-Expert-v2",
                summary="No event selected to explain.",
            )

        cmd = str(event.get("command") or "")
        scores = event.get("scores") or {}
        overall = int(scores.get("overall_risk", 0) or 0)
        sev = str(event.get("severity") or "LOW")
        alert_title = event.get("alert_title") or sev
        factors = event.get("factors") or []

        summary = (
            f"Command `{cmd}` scored {overall}/100 ({sev} — {alert_title}). "
            f"Sub-scores: Command={scores.get('command_risk', 0)}, "
            f"User Anomaly={scores.get('user_anomaly', 0)}, "
            f"Keystroke={scores.get('keystroke_anomaly', 0)}, "
            f"Sys/Net={scores.get('system_network_impact', 0)}."
        )

        explanations: List[str] = []
        red = event.get("redaction") or {}
        if red.get("has_leak"):
            explanations.append(
                f"Secret Exposure: ShellSense redacted sensitive credentials in-memory "
                f"(max entropy {red.get('max_entropy', 0.0):.2f} bits/char) before logging."
            )
        env_a = event.get("env_analysis") or {}
        for d in env_a.get("diffs") or []:
            explanations.append(
                f"Environment Tampering ({d.get('variable')}): {d.get('reason')} "
                f"[observed: `{d.get('new_value')}`]."
            )
        net_a = event.get("network_analysis") or {}
        if net_a.get("connections"):
            conns = ", ".join(
                f"{c.get('domain') or c.get('ip')}:{c.get('port')}/{c.get('protocol', 'tcp')}"
                for c in net_a["connections"]
            )
            explanations.append(f"Outbound Network Activity: Targets {conns}.")
        if net_a.get("post_sensitive_access"):
            explanations.append(
                "Correlation Warning: This network command ran shortly after accessing a sensitive local file."
            )
        ks_d = event.get("keystroke_dynamics") or {}
        if ks_d.get("has_data"):
            explanations.append(
                f"Keystroke Dynamics: {ks_d.get('keys_per_sec', 0):.1f} keys/sec, "
                f"avg interval {ks_d.get('avg_iki_ms', 0):.1f} ms, "
                f"correction rate {ks_d.get('correction_rate_pct', 0):.1f}%"
                + (" [PASTE BURST]" if _is_paste_burst(ks_d) else "")
            )
        if not explanations and factors:
            explanations.extend(str(f) for f in factors)
        if not explanations:
            explanations.append("Matches normal user baseline behavior with no suspicious indicators.")

        tips = [quick_tip_for_event(event)]
        single_hist = HistoryAnalysis()
        extra_tips = self._build_prioritized_tips([event], single_hist)
        for t in extra_tips:
            if t not in tips:
                tips.append(t)

        return AIInsight(
            title=f"Event Explanation: {alert_title} ({overall}/100)",
            backend_used="builtin",
            model_used="ShellSense-Local-Expert-v2",
            summary=summary,
            explanations=explanations,
            tips_and_guide=tips,
        )

    # ------------------------------------------------------------------
    # Public High-Level Advisor APIs (Local LLM + Offline Fallback)
    # ------------------------------------------------------------------
    def analyze_session(
        self,
        events: Optional[List[Dict[str, Any]]] = None,
        profile: Optional[Dict[str, Any]] = None,
        history_analysis: Optional[HistoryAnalysis] = None,
    ) -> AIInsight:
        """Read all ShellSense outputs and generate a full explanation, tips & guide."""
        evs = events if events is not None else self.storage.load_events(limit=500)
        prof = profile if profile is not None else self.storage.load_profile()
        hist = history_analysis or self.history_analyzer.analyze(events=evs)

        digest = self.build_full_context_digest(events=evs, profile=prof, history_analysis=hist)
        builtin = self._builtin_session_insight(digest, evs, hist)
        status = self.detect_status()

        if status.generative_llm_available and evs:
            sys_prompt = (
                "You are a friendly assistant explaining someone's terminal activity to a beginner. "
                "Keep it very short (under 90 words), simple, and conversational — NO technical jargon, "
                "NO raw score numbers like +25, NO sub-scores. Use 3 tiny sections:\n"
                "- **What happened:** 1-2 short sentences.\n"
                "- **Is it safe?** 1 short sentence.\n"
                "- **What to do:** 2 simple bullets."
            )
            user_prompt = (
                "Analyze this complete ShellSense 2.0 telemetry snapshot:\n"
                + self.format_llm_digest(digest)
            )
            llm_text = self._call_local_llm(status, sys_prompt, user_prompt)
            if llm_text:
                builtin.backend_used = status.active_backend
                builtin.model_used = status.selected_model
                builtin.raw_response = llm_text
                builtin.status_note = status.message
                return builtin

        builtin.used_fallback = status.active_backend != "builtin"
        builtin.status_note = getattr(self, "_last_llm_error", "") or status.message
        return builtin

    def explain_event(
        self,
        event: Dict[str, Any],
        all_events: Optional[List[Dict[str, Any]]] = None,
    ) -> AIInsight:
        """Explain one ShellSense event in plain English and provide remediation tips."""
        builtin = self._builtin_explain_event(event)
        status = self.detect_status()

        if status.generative_llm_available and event:
            sys_prompt = (
                "You are a friendly assistant explaining a terminal command to a beginner. "
                "Keep it under 80 words, plain everyday language, NO jargon or raw '+25' numbers:\n"
                "- **What it does:** 1 short sentence.\n"
                "- **Why it was flagged:** 1 short sentence.\n"
                "- **Safer way:** 1 short tip."
            )
            compact_ev = {
                "timestamp": event.get("timestamp"),
                "command": event.get("command"),
                "cwd": event.get("cwd"),
                "exit_code": event.get("exit_code"),
                "scores": event.get("scores"),
                "severity": event.get("severity"),
                "alert_title": event.get("alert_title"),
                "factors": event.get("factors"),
                "env_diffs": (event.get("env_analysis") or {}).get("diffs"),
                "network_connections": (event.get("network_analysis") or {}).get("connections"),
                "system_impacts": (event.get("system_impact") or {}).get("impacts"),
                "keystroke": event.get("keystroke_dynamics"),
            }
            context_obj: Dict[str, Any] = {"selected_event": compact_ev}
            if all_events:
                context_obj["recent_commands"] = [
                    {"ts": e.get("timestamp"), "cmd": e.get("command"), "risk": (e.get("scores") or {}).get("overall_risk")}
                    for e in all_events[-5:]
                ]
            user_prompt = "Explain this ShellSense event:\n" + json.dumps(context_obj, separators=(",", ":"))
            llm_text = self._call_local_llm(status, sys_prompt, user_prompt)
            if llm_text:
                builtin.backend_used = status.active_backend
                builtin.model_used = status.selected_model
                builtin.raw_response = llm_text
                builtin.status_note = status.message
                return builtin

        builtin.used_fallback = status.active_backend != "builtin"
        builtin.status_note = getattr(self, "_last_llm_error", "") or status.message
        return builtin

    def generate_tips_and_guide(
        self,
        events: Optional[List[Dict[str, Any]]] = None,
        profile: Optional[Dict[str, Any]] = None,
        history_analysis: Optional[HistoryAnalysis] = None,
    ) -> AIInsight:
        """Generate a focused Security Tips, Hardening & Workflow Guide from all ShellSense data."""
        evs = events if events is not None else self.storage.load_events(limit=500)
        prof = profile if profile is not None else self.storage.load_profile()
        hist = history_analysis or self.history_analyzer.analyze(events=evs)
        digest = self.build_full_context_digest(events=evs, profile=prof, history_analysis=hist)

        tips = self._build_prioritized_tips(evs, hist)
        chains = self._synthesize_attack_chains(evs)
        insight = AIInsight(
            title="ShellSense Security Tips & Hardening Guide",
            backend_used="builtin",
            model_used="ShellSense-Local-Expert-v2",
            summary=(
                f"Prioritized {len(tips)} actionable recommendation(s) derived from "
                f"{digest['summary']['total_events']} logged events, environment diffs, "
                "network correlations, behavior baseline, and bash workflow patterns."
            ),
            attack_chains=chains,
            tips_and_guide=tips,
        )
        status = self.detect_status()
        if status.generative_llm_available and evs:
            sys_prompt = (
                "You are a friendly assistant. Give 3 short, easy-to-read safety tips (under 80 words total) "
                "in plain everyday words based on what the user ran. No jargon."
            )
            llm_text = self._call_local_llm(status, sys_prompt, self.format_llm_digest(digest))
            if llm_text:
                insight.backend_used = status.active_backend
                insight.model_used = status.selected_model
                insight.raw_response = llm_text
                insight.status_note = status.message
                return insight

        insight.status_note = getattr(self, "_last_llm_error", "") or status.message
        return insight

    def ask(
        self,
        question: str,
        events: Optional[List[Dict[str, Any]]] = None,
        selected_event: Optional[Dict[str, Any]] = None,
        profile: Optional[Dict[str, Any]] = None,
    ) -> AIInsight:
        """Answer an optional user question grounded in all ShellSense outputs."""
        q = (question or "").strip()
        if not q:
            return self.analyze_session(events=events, profile=profile)

        evs = events if events is not None else self.storage.load_events(limit=500)
        prof = profile if profile is not None else self.storage.load_profile()
        hist = self.history_analyzer.analyze(events=evs)
        digest = self.build_full_context_digest(events=evs, profile=prof, history_analysis=hist)

        status = self.detect_status()
        if status.generative_llm_available:
            sys_prompt = (
                "You are a friendly assistant answering a beginner's question about their terminal activity. "
                "Use ONLY the provided data. Reply in 2-4 short, simple sentences (under 80 words) with "
                "plain everyday language and zero technical jargon."
            )
            user_msg = f"QUESTION: {q}\n\nTELEMETRY:\n{self.format_llm_digest(digest)}"
            if selected_event:
                user_msg += (
                    "\n\nSELECTED_EVENT: "
                    + json.dumps(
                        {
                            "command": selected_event.get("command"),
                            "scores": selected_event.get("scores"),
                            "severity": selected_event.get("severity"),
                            "alert_title": selected_event.get("alert_title"),
                            "factors": selected_event.get("factors"),
                        },
                        separators=(",", ":"),
                    )
                )
            llm_text = self._call_local_llm(status, sys_prompt, user_msg)
            if llm_text:
                return AIInsight(
                    title=f"Local AI Answer: {q[:60]}",
                    backend_used=status.active_backend,
                    model_used=status.selected_model,
                    summary=f"Question: {q}",
                    raw_response=llm_text,
                    status_note=status.message,
                )

        # Smart offline answer matching relevant telemetry
        q_low = q.lower()
        stop_words = {
            "why", "was", "were", "what", "how", "who", "when", "where", "which",
            "the", "and", "for", "with", "this", "that", "flagged", "explain",
            "about", "tell", "show", "did", "does", "can", "you", "are", "from",
        }
        tokens = [
            t for t in re.findall(r"[a-z0-9_./:-]+", q_low)
            if len(t) >= 2 and t not in stop_words
        ]

        def _event_hit_score(ev: Dict[str, Any]) -> int:
            hay = " ".join(
                [
                    str(ev.get("command", "")),
                    str(ev.get("alert_title") or ""),
                    " ".join(str(f) for f in (ev.get("factors") or [])),
                ]
            ).lower()
            hits = 0
            for tok in tokens:
                if len(tok) <= 3:
                    if re.search(rf"(?<![a-z0-9]){re.escape(tok)}(?![a-z0-9])", hay):
                        hits += 1
                elif tok in hay:
                    hits += 1
            return hits

        scored_matches = [
            (hits, int((e.get("scores") or {}).get("overall_risk", 0) or 0), e)
            for e in evs
            if (hits := _event_hit_score(e)) > 0
        ]
        if selected_event and ("this" in q_low or "selected" in q_low or not scored_matches):
            base = self._builtin_explain_event(selected_event)
            base.title = f"Offline Answer: {q[:60]}"
            base.status_note = status.message
            return base
        if scored_matches:
            scored_matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
            target = scored_matches[0][2]
            base = self._builtin_explain_event(target)
            base.title = f"Offline Answer: {q[:60]}"
            base.summary = f"Matched {len(scored_matches)} relevant event(s). Highest-risk match: " + base.summary
            base.status_note = status.message
            return base

        base = self._builtin_session_insight(digest, evs, hist)
        base.title = f"Offline Answer: {q[:60]}"
        base.status_note = status.message
        return base
