#!/usr/bin/env bash
# Try ShellSense without installing it. Everything stays inside this folder.
#   ./try.sh watch       open a watched terminal (type "exit" to stop watching)
#   ./try.sh dashboard   see what was caught
#   ./try.sh demo        dashboard with made-up sample data
#   ./try.sh reset       forget everything that was recorded
#   ./try.sh video       start empty, clean prompt, "shellsense" works (for recording)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA="$ROOT/.shellsense/try"
PY="$ROOT/.venv/bin/python"

if [[ ! -x "$PY" ]]; then
    echo "First run: setting up (downloads the Python packages)..."
    python3 -m venv "$ROOT/.venv"
    "$PY" -m pip install -q -r "$ROOT/requirements.txt"
fi
mkdir -p "$DATA/bin" "$DATA/home"

# The dashboard gets an empty HOME so your real command history never shows
dashboard() { HOME="$DATA/home" SHELLSENSE_HOME="$DATA" "$PY" "$ROOT/shellsense.py" "$@"; }

case "${1:-}" in
    watch|video)
        mode="$1"
        [[ "$mode" == video ]] && rm -rf "$DATA" && mkdir -p "$DATA/bin" "$DATA/home"
        if [[ -n "${__SHELLSENSE_HOOK_LOADED:-}" ]]; then
            echo "This terminal is already being watched."; exit 0
        fi
        helper="$DATA/bin/shellsense_helper"
        if [[ ! -x "$helper" || "$ROOT/native/shellsense_helper.c" -nt "$helper" ]]; then
            gcc -O2 "$ROOT/native/shellsense_helper.c" -lutil -o "$helper" || echo "No C compiler: typing speed will not be measured."
        fi
        cat > "$DATA/watch.bashrc" <<RC
$([[ "$mode" == video ]] || echo '[[ -f ~/.bashrc ]] && source ~/.bashrc')
export SHELLSENSE_HOME="$DATA" SHELLSENSE_PYTHON="$PY" SHELLSENSE_REPO_DIR="$ROOT"
source "$ROOT/hooks/shellsense_hook.sh"
PS1="(watched) \$PS1"
shellsense() { HOME="$DATA/home" SHELLSENSE_HOME="$DATA" "$PY" "$ROOT/shellsense.py" "\$@"; }
$([[ "$mode" != video ]] || printf '%s\n' "PS1='demo\$ '" "HISTFILE='$DATA/history'" clear)
RC
        [[ "$mode" == video ]] || echo "ShellSense is watching this terminal only. Type 'exit' to stop."
        if [[ -x "$helper" ]]; then
            SHELL=/bin/bash "$helper" --pty --rcfile "$DATA/watch.bashrc" -i
        else
            bash --rcfile "$DATA/watch.bashrc" -i
        fi
        echo "Stopped watching."
        ;;
    dashboard) dashboard ;;
    demo) dashboard --demo ;;
    reset) rm -rf "$DATA"; echo "Everything recorded has been forgotten." ;;
    *) sed -n '2,7p' "${BASH_SOURCE[0]}" | sed 's/^# \?//' ;;
esac
