# ShellSense

A local, privacy-first Linux terminal security and behavior analyzer with an interactive Textual TUI, non-intrusive Bash hook, explainable risk scoring, and offline local AI analysis.

## Features
- **Real-Time Bash Hook (`hooks/shellsense_hook.sh`):** Captures executed commands, exit codes, working directories, and sensitive environment variables while filtering terminal integration internals.
- **In-Memory Secret Redaction (`core/redactor.py`):** Masks API keys, tokens, auth headers, and high-entropy secrets before anything is written to disk.
- **Explainable Risk & Behavior Engine (`core/risk_engine.py`, `core/behavior_engine.py`):** Scores commands (0-100) for dangerous flags, `sudo` spikes, remote pipe-to-shell scripts, payload obfuscation, and baseline anomalies.
- **Environment, Network & System Monitors (`core/env_monitor.py`, `core/network_correlator.py`, `core/system_impact.py`):** Detects `PATH` hijacking, `LD_PRELOAD` injection, raw IP/unusual-port connections, and changes to users, `sudoers`, `sshd`, or services.
- **Keystroke Dynamics & Workflow Insights (`core/keystroke_dynamics.py`, `core/history_workflows.py`):** Flags paste-burst inputs and suggests shell aliases for repeated workflows.
- **100% Local AI Advisor (`core/ai_advisor.py`):** Supports local Ollama models, local `llama-server` (GGUF), or a zero-dependency built-in offline engine — all strictly restricted to localhost.
- **Interactive TUI & Standalone HTML Reports (`tui/app.py`, `core/html_exporter.py`):** 8-tab dashboard plus self-contained HTML security report export.

## Installation
```bash
git clone https://github.com/mananjfr/shellsense.git
cd shellsense
bash install.sh
```

To enable real-time Bash monitoring, add this to `~/.bashrc`:
```bash
export SHELLSENSE_REPO_DIR="/path/to/shellsense"
source "/path/to/shellsense/hooks/shellsense_hook.sh"
```

## Usage
```bash
# Launch the interactive TUI dashboard
~/.shellsense/bin/shellsense

# Launch with isolated simulated demo events (does not overwrite your real logs)
~/.shellsense/bin/shellsense --demo

# Local AI CLI commands
~/.shellsense/bin/shellsense --ai-status
~/.shellsense/bin/shellsense --ai-summary
~/.shellsense/bin/shellsense --ai-explain-latest
~/.shellsense/bin/shellsense --ai-tips
~/.shellsense/bin/shellsense --ai-ask "Why was this command flagged?"

# Switch local AI models anytime
~/.shellsense/bin/shellsense --list-models
~/.shellsense/bin/shellsense --set-model qwen3:0.6b

# Export standalone HTML report
~/.shellsense/bin/shellsense --export
```

## Running Tests
```bash
python3 -m pytest -v
```
