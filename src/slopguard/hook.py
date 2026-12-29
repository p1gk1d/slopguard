"""Agent PreToolUse hook handler for intercepting hallucinated package installs.

Supports reading standard JSON hook payloads from AI coding agents (such as
Claude Code, Codex, Cursor, or Antigravity hooks) or raw shell command strings,
extracting target Python packages from install commands, and blocking high-risk
or non-existent packages before installation runs.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Any

from slopguard.extractors.python_deps import parse_requirement_name
from slopguard.models import RiskLevel, VerificationResult
from slopguard.verifiers.base import BaseVerifier
from slopguard.verifiers.pypi import PyPIVerifier

# Flags whose next argument is a value (not a package name).
_FLAGS_WITH_VALUE = frozenset(
    {
        "-r",
        "--requirement",
        "-c",
        "--constraint",
        "-e",
        "--editable",
        "-t",
        "--target",
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "--trusted-host",
        "--platform",
        "--python-version",
        "--implementation",
        "--abi",
        "--cache-dir",
        "--prefix",
        "--root",
        "--group",
        "-G",
    }
)

_CHAIN_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;|\n)\s*")


@dataclass
class HookDecision:
    """Result of evaluating an agent command hook."""

    allowed: bool
    command: str
    checked_packages: list[str] = field(default_factory=list)
    results: list[VerificationResult] = field(default_factory=list)
    reason: str = ""

    @property
    def blocking_results(self) -> list[VerificationResult]:
        return [
            r for r in self.results if r.risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH)
        ]


def extract_command_from_hook_payload(raw_input: str) -> str:
    """Extract a shell command string from an agent JSON hook payload or plain text."""
    text = raw_input.strip()
    if not text:
        return ""
    if not text.startswith("{"):
        return text

    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError:
        return text

    if not isinstance(data, dict):
        return ""

    # Common agent hook schemas:
    # 1. {"tool_name": "Bash", "tool_input": {"command": "..."}}
    # 2. {"tool_input": {"CommandLine": "..."}}
    # 3. {"command": "..."} / {"cmd": "..."}
    tool_input = data.get("tool_input")
    if isinstance(tool_input, dict):
        for key in ("command", "CommandLine", "cmd", "script"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()

    for key in ("command", "CommandLine", "cmd"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()

    return ""


def _parse_install_tokens(tokens: list[str]) -> list[str]:
    """Extract package names from a tokenized single shell command."""
    if not tokens:
        return []

    # Locate the subcommand index where package arguments begin.
    start_idx: int | None = None
    lower = [t.lower() for t in tokens]

    for idx, tok in enumerate(lower):
        # Match: pip install ..., pip3 install ..., python -m pip install ..., uv pip install ...
        if tok == "install" and idx >= 1:
            prev = lower[idx - 1]
            if prev.endswith(("pip", "pip3", "pip.exe", "pip3.exe")):
                start_idx = idx + 1
                break
        # Match: uv add ..., poetry add ...
        if tok == "add" and idx >= 1:
            prev = lower[idx - 1]
            if prev.endswith(("uv", "uv.exe", "poetry", "poetry.exe")):
                start_idx = idx + 1
                break

    if start_idx is None:
        return []

    packages: list[str] = []
    skip_next = False
    for tok in tokens[start_idx:]:
        if skip_next:
            skip_next = False
            continue
        if tok in _FLAGS_WITH_VALUE:
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        # Ignore local paths/wheels/URLs
        if tok.endswith((".whl", ".tar.gz", ".zip")) or "/" in tok or "\\" in tok:
            continue
        pkg = parse_requirement_name(tok)
        if pkg:
            normalized = pkg.lower().replace("_", "-")
            if normalized not in packages:
                packages.append(normalized)
    return packages


def extract_packages_from_command(command: str) -> list[str]:
    """Extract Python package names from one or more chained shell install commands."""
    if not command or not command.strip():
        return []

    found: list[str] = []
    for segment in _CHAIN_SPLIT_RE.split(command):
        segment = segment.strip()
        if not segment:
            continue
        try:
            tokens = shlex.split(segment, posix=True)
        except ValueError:
            tokens = segment.split()
        for pkg in _parse_install_tokens(tokens):
            if pkg not in found:
                found.append(pkg)
    return found


def evaluate_command_hook(
    command: str,
    verifier: BaseVerifier | None = None,
) -> HookDecision:
    """Verify all Python packages referenced in an agent install command."""
    packages = extract_packages_from_command(command)
    if not packages:
        return HookDecision(allowed=True, command=command)

    active_verifier = verifier or PyPIVerifier()
    results = [active_verifier.verify(pkg) for pkg in packages]
    blocking = [r for r in results if r.risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH)]

    if not blocking:
        return HookDecision(
            allowed=True,
            command=command,
            checked_packages=packages,
            results=results,
        )

    lines = ["[SlopGuard Blocked] Suspicious or hallucinated package(s) detected:"]
    for item in blocking:
        detail = "; ".join(item.reasons)
        suggestion = (
            f" Did you mean: {', '.join(item.suggestions)}?" if item.suggestions else ""
        )
        lines.append(f"  - {item.package} [{item.risk_level.value.upper()}]: {detail}{suggestion}")

    return HookDecision(
        allowed=False,
        command=command,
        checked_packages=packages,
        results=results,
        reason="\n".join(lines),
    )
