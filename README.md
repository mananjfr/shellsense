# ShellSense

A local, privacy-first Linux terminal security and behavior analyzer with an interactive Textual TUI, non-intrusive Bash hook, explainable risk scoring, and offline local AI analysis.

<p align="center">
  <a href="media/demo.mp4"><img src="media/demo.gif" width="480" alt="ShellSense demo: risky commands scored and explained in the terminal dashboard"></a><br>
  <a href="media/demo.mp4">Watch the full-quality video</a>
</p>

## Features
- **Real-Time Bash Hook (`hooks/shellsense_hook.sh`):** Captures executed commands, exit codes, working directories, and sensitive environment variables while filtering terminal integration internals.
- **In-Memory Secret Redaction (`core/redactor.py`):** Masks API keys, tokens, auth headers, and high-entropy secrets before anything is written to disk.
- **Explainable Risk & Behavior Engine (`core/risk_engine.py`, `core/behavior_engine.py`):** Scores commands (0-100) for dangerous flags, `sudo` spikes, remote pipe-to-shell scripts, payload obfuscation, and baseline anomalies.
- **Environment, Network & System Monitors (`core/env_monitor.py`, `core/network_correlator.py`, `core/system_impact.py`):** Detects `PATH` hijacking, `LD_PRELOAD` injection, raw IP/unusual-port connections, and changes to users, `sudoers`, `sshd`, or services.
- **Keystroke Dynamics & Workflow Insights (`core/keystroke_dynamics.py`, `core/history_workflows.py`, `native/shellsense_helper.c`):** Includes a transparent `--pty` pass-through wrapper (`shellsense_helper --pty`) that measures typing speed, inter-key interval, and backspace rate at the Bash prompt (pausing automatically during `sudo`, `vim`, or `ssh` and never storing typed characters) to flag pasted input and, after learning 20 commands, a typing speed very unlike your own (a hint, not proof of who is typing), plus suggests shell aliases for repeated workflows.
- **100% Local AI Advisor (`core/ai_advisor.py`):** Supports local Ollama models, local `llama-server` (GGUF), or a zero-dependency built-in offline engine — all strictly restricted to localhost.
- **Interactive TUI & Standalone HTML Reports (`tui/app.py`, `core/html_exporter.py`):** 6-tab dashboard plus self-contained HTML security report export.

## Installation
```bash
git clone https://github.com/mananjfr/shellsense.git
cd shellsense
bash install.sh
```
Open a new terminal and type `shellsense`.

**The installer adds a block to `~/.bashrc`, so every new Bash terminal is watched, also after a restart.**
Secrets are hidden before anything is saved, and data stays in `~/.shellsense`. Keep the cloned folder where it is.

- `bash install.sh --no-watch`: get the command without automatic watching
- `bash install.sh --uninstall`: remove ShellSense, its data and the `~/.bashrc` block

## Dashboard Keyboard Shortcuts
- `1`–`6`: Switch tabs (AI Advisor is `2`)
- `f`: Show only alerts
- `a`: Explain the selected command using Local AI
- `e`: Export standalone HTML report
- `d`: Toggle Demo Simulation replay (`demo:on` / `demo:off`)
- `r`: Refresh dashboard from local logs
- `q`: Quit dashboard

## Try it without installing
```bash
./try.sh watch       # a terminal that is watched until you type exit
./try.sh dashboard   # see what was caught
./try.sh demo        # sample data
./try.sh reset       # forget everything recorded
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
