"""Command-line interface for SlopGuard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from slopguard import __version__
from slopguard.engine import ScanEngine
from slopguard.extractors.python_deps import PythonDependencyExtractor
from slopguard.models import RiskLevel
from slopguard.reporter import render_json, render_text
from slopguard.verifiers.pypi import PyPIVerifier


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog="slopguard",
        description="Detect AI-hallucinated packages and slopsquatting risks.",
    )
    parser.add_argument("--version", action="version", version=f"slopguard {__version__}")

    subparsers = parser.add_subparsers(dest="command")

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
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command != "check":
        parser.print_help()
        return 0

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target path does not exist: {target}", file=sys.stderr)
        return 2

    engine = ScanEngine(
        extractors=[PythonDependencyExtractor(include_source_imports=args.include_imports)],
        verifiers={"pypi": PyPIVerifier(timeout=args.timeout, offline=args.offline)},
    )
    results = engine.scan(target)

    if args.format == "json":
        print(render_json(results))
    else:
        print(render_text(results, use_color=not args.no_color))

    has_blocking_risk = any(
        r.risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH) for r in results
    )
    return 1 if has_blocking_risk else 0


if __name__ == "__main__":
    raise SystemExit(main())
