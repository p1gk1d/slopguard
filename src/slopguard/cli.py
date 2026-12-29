"""Command-line interface for SlopGuard."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from slopguard import __version__
from slopguard.engine import ScanEngine
from slopguard.extractors.python_deps import PythonDependencyExtractor
from slopguard.hook import evaluate_command_hook, extract_command_from_hook_payload
from slopguard.models import RiskLevel
from slopguard.notifier import send_desktop_notification
from slopguard.reporter import render_json, render_text
from slopguard.verifiers.pypi import PyPIVerifier


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog="slopguard",
        description=(
            "Detect AI-hallucinated packages and slopsquatting risks. "
            "Run `slopguard` with no arguments to scan the current directory."
        ),
    )
    parser.add_argument("--version", action="version", version=f"slopguard {__version__}")

    subparsers = parser.add_subparsers(dest="command")

    # 1. check
    check_parser = subparsers.add_parser(
        "check",
        help="Scan a file or directory for hallucinated or suspicious dependencies.",
    )
    check_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Target file or directory to scan (default: current directory).",
    )
    check_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output report format (default: text).",
    )
    check_parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip live registry queries and use built-in allowlist only.",
    )
    check_parser.add_argument(
        "--include-imports",
        action="store_true",
        help="Also scan Python source files (.py) for third-party import statements.",
    )
    check_parser.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="HTTP timeout in seconds for registry lookups (default: 8.0).",
    )
    check_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal output.",
    )

    # 2. hook (PreToolUse background interceptor for AI agents)
    hook_parser = subparsers.add_parser(
        "hook",
        help="Intercept AI agent install commands via PreToolUse hook (reads stdin JSON).",
    )
    hook_parser.add_argument(
        "--command",
        dest="hook_command",
        default=None,
        help="Optional shell command string to test directly instead of reading stdin.",
    )
    hook_parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip live registry queries and use built-in allowlist only.",
    )
    hook_parser.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="HTTP timeout in seconds for registry lookups (default: 8.0).",
    )
    hook_parser.add_argument(
        "--no-notify",
        action="store_true",
        help="Disable desktop toast notification when blocking a risky package.",
    )

    # 3. pip (safe wrapper: `slopguard pip install ...`)
    pip_parser = subparsers.add_parser(
        "pip",
        help="Safe pip wrapper: verify packages before running `pip install`.",
    )
    pip_parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip live registry queries and use built-in allowlist only.",
    )
    pip_parser.add_argument(
        "--no-notify",
        action="store_true",
        help="Disable desktop toast notification when blocking a risky package.",
    )
    pip_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify packages without actually invoking pip.",
    )
    pip_parser.add_argument(
        "pip_args",
        nargs=argparse.REMAINDER,
        help="Arguments forwarded to pip (e.g., `install requests`).",
    )

    # 4. init (one-command setup for Agent Hook / Git Pre-commit)
    init_parser = subparsers.add_parser(
        "init",
        help="Generate plug-and-play AI Agent hook config (and optional Git pre-commit hook).",
    )
    init_parser.add_argument(
        "target_dir",
        nargs="?",
        default=".",
        help="Project root directory (default: current directory).",
    )
    init_parser.add_argument(
        "--git-hook",
        action="store_true",
        help="Also install a .git/hooks/pre-commit check if a Git repo exists.",
    )

    return parser


def _run_check(
    target: Path,
    fmt: str = "text",
    offline: bool = False,
    include_imports: bool = False,
    timeout: float = 8.0,
    no_color: bool = False,
) -> int:
    if not target.exists():
        print(f"Error: target path does not exist: {target}", file=sys.stderr)
        return 2

    engine = ScanEngine(
        extractors=[PythonDependencyExtractor(include_source_imports=include_imports)],
        verifiers={"pypi": PyPIVerifier(timeout=timeout, offline=offline)},
    )
    results = engine.scan(target)

    if fmt == "json":
        print(render_json(results))
    else:
        print(render_text(results, use_color=not no_color))

    has_blocking_risk = any(
        r.risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH) for r in results
    )
    return 1 if has_blocking_risk else 0


def _run_hook(
    command_arg: str | None,
    offline: bool,
    timeout: float,
    no_notify: bool,
) -> int:
    raw = command_arg if command_arg is not None else sys.stdin.read()
    command = extract_command_from_hook_payload(raw)
    if not command:
        return 0

    verifier = PyPIVerifier(timeout=timeout, offline=offline)
    decision = evaluate_command_hook(command, verifier=verifier)

    if decision.allowed:
        return 0

    print(decision.reason, file=sys.stderr)
    if not no_notify:
        pkgs = ", ".join(r.package for r in decision.blocking_results)
        send_desktop_notification(
            title="SlopGuard Blocked Risky Install",
            message=f"Suspicious/hallucinated package(s): {pkgs}",
        )
    # Exit code 2 is the standard PreToolUse blocking signal for agent hooks.
    return 2


def _run_pip_wrapper(
    pip_args: list[str],
    offline: bool,
    no_notify: bool,
    dry_run: bool,
) -> int:
    if not pip_args:
        print("Usage: slopguard pip install <package> [package ...]", file=sys.stderr)
        return 2

    command = "pip " + " ".join(pip_args)
    decision = evaluate_command_hook(command, verifier=PyPIVerifier(offline=offline))
    if not decision.allowed:
        print(decision.reason, file=sys.stderr)
        if not no_notify:
            pkgs = ", ".join(r.package for r in decision.blocking_results)
            send_desktop_notification(
                title="SlopGuard Blocked pip install",
                message=f"Suspicious/hallucinated package(s): {pkgs}",
            )
        return 1

    if dry_run:
        checked = ", ".join(decision.checked_packages) or "(none)"
        print(f"SlopGuard [dry-run]: Verified safe packages: {checked}")
        return 0

    proc = subprocess.run([sys.executable, "-m", "pip", *pip_args])
    return proc.returncode


def _run_init(target_dir: Path, install_git_hook: bool) -> int:
    if not target_dir.exists() or not target_dir.is_dir():
        print(f"Error: directory does not exist: {target_dir}", file=sys.stderr)
        return 2

    # Write a ready-to-use PreToolUse hook configuration snippet.
    hook_config = {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash|run_command|Terminal",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "slopguard hook",
                        }
                    ],
                }
            ]
        }
    }
    config_path = target_dir / ".slopguard-hook.json"
    config_path.write_text(json.dumps(hook_config, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] Wrote Agent Hook config template to: {config_path}")

    if install_git_hook:
        git_hooks_dir = target_dir / ".git" / "hooks"
        if git_hooks_dir.is_dir():
            pre_commit = git_hooks_dir / "pre-commit"
            pre_commit.write_text(
                "#!/bin/sh\n"
                "# Auto-generated by SlopGuard\n"
                "slopguard check .\n",
                encoding="utf-8",
            )
            print(f"[OK] Installed Git pre-commit hook at: {pre_commit}")
        else:
            print("[!] Skipped Git hook: no .git directory found.")

    print("Tip: You can now run `slopguard` anytime, or wire `.slopguard-hook.json` into your Agent.")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    # Friendly default: running `slopguard` with no subcommand scans current directory.
    if args.command is None:
        return _run_check(Path("."))

    if args.command == "check":
        return _run_check(
            target=Path(args.target),
            fmt=args.format,
            offline=args.offline,
            include_imports=args.include_imports,
            timeout=args.timeout,
            no_color=args.no_color,
        )

    if args.command == "hook":
        return _run_hook(
            command_arg=args.hook_command,
            offline=args.offline,
            timeout=args.timeout,
            no_notify=args.no_notify,
        )

    if args.command == "pip":
        return _run_pip_wrapper(
            pip_args=args.pip_args,
            offline=args.offline,
            no_notify=args.no_notify,
            dry_run=args.dry_run,
        )

    if args.command == "init":
        return _run_init(
            target_dir=Path(args.target_dir),
            install_git_hook=args.git_hook,
        )

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
