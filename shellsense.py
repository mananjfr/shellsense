#!/usr/bin/env python3
"""ShellSense 2.0 CLI Entrypoint."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from core.ai_advisor import (
    DEFAULT_RECOMMENDED_MODEL,
    AIInsight,
    LocalAIAdvisor,
    find_ollama_binary,
    setup_local_llamacpp,
    setup_local_ollama,
)
from core.html_exporter import HTMLExporter
from core.storage import LocalStorage
from demo.simulate_events import run_demo_simulation
from tui.app import run_tui


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="shellsense",
        description="ShellSense 2.0 — Local Terminal Security & Behavior Analyzer",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Populate safe simulated events and launch the TUI",
    )
    parser.add_argument(
        "--simulate-only",
        action="store_true",
        help="Run safe demo simulation into ~/.shellsense/events.jsonl and exit",
    )
    parser.add_argument(
        "--export",
        action="store_true",
        help="Export standalone HTML report from local logs and exit",
    )
    parser.add_argument(
        "--ai-summary",
        action="store_true",
        help="Read all local ShellSense telemetry and print AI briefing, explanations & tips",
    )
    parser.add_argument(
        "--ai-tips",
        action="store_true",
        help="Print prioritized local AI security tips and hardening guide",
    )
    parser.add_argument(
        "--ai-explain-latest",
        action="store_true",
        help="Use local AI to explain the latest or highest-risk logged event",
    )
    parser.add_argument(
        "--ai-ask",
        type=str,
        default="",
        help="Ask the local AI a question about ShellSense's analysis",
    )
    parser.add_argument(
        "--ai-status",
        action="store_true",
        help="Check local AI backend status and installed local models",
    )
    parser.add_argument(
        "--setup-ai",
        action="store_true",
        help="Install lightweight local LLM runtime (llama.cpp or Ollama, no sudo) and download a fast model",
    )
    parser.add_argument(
        "--ai-runtime",
        type=str,
        choices=["auto", "llamacpp", "ollama"],
        default="auto",
        help="Local AI runtime for --setup-ai (default: auto -> lightweight llama.cpp CPU server, or Ollama if installed)",
    )
    parser.add_argument(
        "--ai-model",
        type=str,
        default=None,
        help="Model key/name (for --setup-ai, or one-off override for --ai-* commands)",
    )
    parser.add_argument(
        "--list-models",
        action="store_true",
        help="List all available local AI models (Ollama and GGUF) and show the active one",
    )
    parser.add_argument(
        "--set-model",
        type=str,
        default="",
        help="Set the default local AI model in config.json (e.g. qwen3:0.6b, qwen3:1.7b, qwen2.5-1.5b-instruct-q4_k_m, auto, builtin)",
    )
    return parser.parse_args(argv)


def _print_insight(insight: AIInsight) -> None:
    md_text = insight.format_markdown()
    try:
        from rich.console import Console
        from rich.markdown import Markdown

        Console().print(Markdown(md_text))
    except ImportError:
        print(md_text)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    storage = LocalStorage()

    if args.setup_ai:
        setup_model = args.ai_model or "qwen2.5-0.5b"
        runtime = args.ai_runtime
        if runtime == "auto":
            runtime = "ollama" if find_ollama_binary(storage.root) else "llamacpp"
        if runtime == "ollama":
            model_name = DEFAULT_RECOMMENDED_MODEL if setup_model == "qwen2.5-0.5b" else setup_model
            ok, msg = setup_local_ollama(storage_root=storage.root, model=model_name)
        else:
            ok, msg = setup_local_llamacpp(storage_root=storage.root, model_key=setup_model)
        print(msg)
        return 0 if ok else 1

    if args.list_models:
        advisor = LocalAIAdvisor(storage=storage)
        cfg = storage.load_config()
        status = advisor.detect_status(auto_start=False)
        ollama_models = advisor._probe_ollama("http://127.0.0.1:11434") or []
        gguf_dir = storage.root / "models"
        gguf_models = (
            sorted(p.stem for p in gguf_dir.glob("*.gguf") if p.is_file() and p.stat().st_size > 1_000_000)
            if gguf_dir.exists()
            else []
        )
        print(f"Configured : backend={cfg.get('ai_backend', 'auto')}, model={cfg.get('ai_model', 'auto')}")
        print(f"Active Now : {status.selected_model} ({status.active_backend} @ {status.endpoint})")
        print("Ollama     :", ", ".join(ollama_models) if ollama_models else "(not running or none installed)")
        print("Local GGUF :", ", ".join(gguf_models) if gguf_models else "(none in ~/.shellsense/models)")
        print("\nSwitch anytime with: shellsense --set-model <model-name>  (or 'auto' / 'builtin')")
        return 0

    if args.set_model:
        target = args.set_model.strip()
        cfg = storage.load_config()
        advisor = LocalAIAdvisor(storage=storage, config=cfg)
        ollama_models = advisor._probe_ollama("http://127.0.0.1:11434") or []
        gguf_dir = storage.root / "models"
        gguf_stems = (
            {p.stem: p for p in gguf_dir.glob("*.gguf") if p.is_file()}
            if gguf_dir.exists()
            else {}
        )
        if target.lower() == "auto":
            cfg["ai_backend"] = "auto"
            cfg["ai_endpoint"] = "http://127.0.0.1:11434"
            cfg["ai_model"] = "auto"
        elif target.lower() == "builtin":
            cfg["ai_backend"] = "builtin"
            cfg["ai_model"] = "auto"
        elif target in ollama_models or ":" in target:
            cfg["ai_backend"] = "ollama"
            cfg["ai_endpoint"] = "http://127.0.0.1:11434"
            cfg["ai_model"] = target
        elif (target[:-5] if target.endswith(".gguf") else target) in gguf_stems or target.endswith(".gguf"):
            gguf_name = target[:-5] if target.endswith(".gguf") else target
            cfg["ai_backend"] = "openai_local"
            cfg["ai_endpoint"] = "http://127.0.0.1:8080"
            cfg["ai_model"] = gguf_name
        else:
            cfg["ai_model"] = target
        storage.save_config(cfg)
        new_status = LocalAIAdvisor(storage=storage, config=cfg).detect_status()
        print(f"Saved model setting -> backend={cfg['ai_backend']}, model={cfg['ai_model']}")
        print(f"Active Now          -> {new_status.selected_model} ({new_status.active_backend} @ {new_status.endpoint})")
        return 0

    if args.simulate_only:
        results = run_demo_simulation(storage=storage, clear_existing=True, resolve_dns=False)
        alerts = sum(1 for r in results if r.get("is_alert"))
        print(f"Simulated {len(results)} events ({alerts} alerts) -> {storage.events_path}")
        return 0

    if args.demo:
        demo_storage = LocalStorage(base_dir=storage.root / "demo")
        demo_storage.save_config(storage.load_config())
        run_demo_simulation(storage=demo_storage, clear_existing=True, resolve_dns=False)
        run_tui(start_in_demo=True, storage=demo_storage)
        return 0

    if args.ai_status:
        cfg = storage.load_config()
        if args.ai_model:
            cfg["ai_model"] = args.ai_model
        status = LocalAIAdvisor(storage=storage, config=cfg).detect_status()
        print(f"Active Backend : {status.active_backend}")
        print(f"Generative LLM : {'yes' if status.generative_llm_available else 'no (builtin fallback)'}")
        print(f"Endpoint       : {status.endpoint}")
        print(f"Model          : {status.selected_model}")
        if status.available_models:
            print(f"Local Models   : {', '.join(status.available_models)}")
        print(f"Status         : {status.message}")
        return 0

    if args.ai_summary or args.ai_tips or args.ai_explain_latest or args.ai_ask:
        cfg = storage.load_config()
        if args.ai_model:
            cfg["ai_model"] = args.ai_model
        advisor = LocalAIAdvisor(storage=storage, config=cfg)
        events = storage.load_events()
        if args.ai_ask:
            selected = max(
                events,
                key=lambda e: int((e.get("scores") or {}).get("overall_risk", 0) or 0),
                default=None,
            )
            insight = advisor.ask(args.ai_ask, events=events, selected_event=selected)
        elif args.ai_explain_latest:
            target = max(
                events,
                key=lambda e: int((e.get("scores") or {}).get("overall_risk", 0) or 0),
                default={},
            )
            insight = advisor.explain_event(target, all_events=events)
        elif args.ai_tips:
            insight = advisor.generate_tips_and_guide(events=events)
        else:
            insight = advisor.analyze_session(events=events)
        _print_insight(insight)
        return 0

    if args.export:
        out = HTMLExporter(storage=storage).export_report(use_llm=True)
        print(f"Exported standalone HTML report: {out}")
        return 0

    run_tui(start_in_demo=args.demo)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
