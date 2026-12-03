#!/usr/bin/env bash
# ShellSense 2.0 Non-Intrusive Bash Hook
# Captures command text, exit code, cwd, timestamp, PID, and sensitive env vars
# and streams events to the local ShellSense collector (redacted in memory before logging).

# Guard against double-sourcing or non-interactive shells
[[ -z "${BASH_VERSION:-}" ]] && return 0
[[ $- != *i* ]] && return 0
[[ -n "${__SHELLSENSE_HOOK_LOADED:-}" ]] && return 0
export __SHELLSENSE_HOOK_LOADED=1

SHELLSENSE_ROOT="${SHELLSENSE_HOME:-$HOME/.shellsense}"
SHELLSENSE_REPO_DIR="${SHELLSENSE_REPO_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
if [[ -z "${SHELLSENSE_PYTHON:-}" ]]; then
    if [[ -x "${SHELLSENSE_ROOT}/venv/bin/python3" ]]; then
        SHELLSENSE_PYTHON="${SHELLSENSE_ROOT}/venv/bin/python3"
    else
        SHELLSENSE_PYTHON="python3"
    fi
fi

__shellsense_cmd=""
__shellsense_cmd_start_ms=""
__shellsense_in_prompt=0

__shellsense_now_ms() {
    if [[ -r /proc/uptime ]]; then
        awk '{printf "%.0f", $1 * 1000}' /proc/uptime 2>/dev/null || date +%s000
    else
        date +%s000
    fi
}

__shellsense_preexec() {
    # Ignore hook-internal commands, prompt functions, and terminal shell integration
    [[ "${__shellsense_in_prompt}" -eq 1 ]] && return 0
    [[ ${#FUNCNAME[@]} -gt 1 ]] && return 0
    local cmd="${BASH_COMMAND}"
    case "${cmd}" in
        __shellsense_*|PROMPT_COMMAND*|*_ksi_*|*KITTY_BASH_*|__vte_*|__bp_*|__starship_*) return 0 ;;
    esac
    if [[ -z "${__shellsense_cmd}" ]]; then
        __shellsense_cmd="${cmd}"
        __shellsense_cmd_start_ms="$(__shellsense_now_ms)"
    fi
}

__shellsense_precmd() {
    local last_exit=$?
    __shellsense_in_prompt=1

    local cmd="${__shellsense_cmd}"
    __shellsense_cmd=""

    if [[ -n "${cmd}" ]]; then
        local end_ms
        end_ms="$(__shellsense_now_ms)"
        local cwd="${PWD}"
        local shell_pid="$$"
        local ks_file="/tmp/.shellsense_ks_${shell_pid}.json"

        # Serialize safely via Python and pipe to local collector asynchronously
        (
            PYTHONPATH="${SHELLSENSE_REPO_DIR}" "${SHELLSENSE_PYTHON}" -c '
import json, os, sys
from datetime import datetime, timezone
from core.pipeline import ShellSensePipeline

ks_stats = None
ks_path = sys.argv[5]
if ks_path and os.path.isfile(ks_path):
    try:
        with open(ks_path, "r", encoding="utf-8") as fh:
            ks_stats = json.load(fh)
    except Exception:
        ks_stats = None
    try:
        os.unlink(ks_path)
    except OSError:
        pass

payload = {
    "command": sys.argv[1],
    "exit_code": int(sys.argv[2]),
    "cwd": sys.argv[3],
    "pid": int(sys.argv[4]),
    "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    "source": "bash_hook",
    "env": {
        "PATH": os.environ.get("PATH", ""),
        "LD_PRELOAD": os.environ.get("LD_PRELOAD", ""),
        "LD_LIBRARY_PATH": os.environ.get("LD_LIBRARY_PATH", ""),
    },
}
if isinstance(ks_stats, dict) and ks_stats.get("total_keys", 0) >= 2:
    payload["keystroke_stats"] = ks_stats
ShellSensePipeline().process_event(payload, persist=True, update_profile=True)
' "${cmd}" "${last_exit}" "${cwd}" "${shell_pid}" "${ks_file}" >/dev/null 2>&1
        ) &
        disown 2>/dev/null || true
    fi

    __shellsense_in_prompt=0
    return "${last_exit}"
}

if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a"* ]]; then
    PROMPT_COMMAND=("__shellsense_precmd" "${PROMPT_COMMAND[@]}")
elif [[ -n "${PROMPT_COMMAND:-}" ]]; then
    PROMPT_COMMAND="__shellsense_precmd; ${PROMPT_COMMAND}"
else
    PROMPT_COMMAND="__shellsense_precmd"
fi

__shellsense_cmd=""
trap '__shellsense_preexec' DEBUG
