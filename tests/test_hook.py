"""Unit tests for Agent Hook interception, notifier, and friendly CLI."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any

from slopguard.cli import main
from slopguard.hook import (
    evaluate_command_hook,
    extract_command_from_hook_payload,
    extract_packages_from_command,
)
from slopguard.models import RiskLevel
from slopguard.notifier import send_desktop_notification
from slopguard.verifiers.pypi import PyPIVerifier


class TestHookParsing(unittest.TestCase):
    def test_extract_command_from_json_payloads(self) -> None:
        claude_payload = json.dumps(
            {"tool_name": "Bash", "tool_input": {"command": "pip install requests"}}
        )
        self.assertEqual(extract_command_from_hook_payload(claude_payload), "pip install requests")

        agy_payload = json.dumps(
            {"tool_input": {"CommandLine": "uv pip install fastapi httpx"}}
        )
        self.assertEqual(
            extract_command_from_hook_payload(agy_payload), "uv pip install fastapi httpx"
        )

        self.assertEqual(
            extract_command_from_hook_payload("pip install numpy"), "pip install numpy"
        )

    def test_extract_packages_from_various_install_commands(self) -> None:
        self.assertEqual(
            extract_packages_from_command("pip install -U requests>=2.31 fake_ai_pkg"),
            ["requests", "fake-ai-pkg"],
        )
        self.assertEqual(
            extract_packages_from_command("python -m pip install -i https://mirror/simple httpx"),
            ["httpx"],
        )
        self.assertEqual(
            extract_packages_from_command("cd app && uv add fastapi pydantic; echo done"),
            ["fastapi", "pydantic"],
        )
        self.assertEqual(
            extract_packages_from_command("pip install -e . -r requirements.txt"),
            [],
        )
        self.assertEqual(
            extract_packages_from_command("git status && ls -la"),
            [],
        )


class TestHookEvaluation(unittest.TestCase):
    def test_allows_safe_popular_packages(self) -> None:
        decision = evaluate_command_hook(
            "pip install requests fastapi",
            verifier=PyPIVerifier(offline=True),
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.checked_packages, ["requests", "fastapi"])

    def test_blocks_hallucinated_package_with_suggestion(self) -> None:
        def mock_404(pkg: str, timeout: float) -> tuple[int, dict[str, Any] | None]:
            return 404, None

        decision = evaluate_command_hook(
            "pip install requests reqeusts",
            verifier=PyPIVerifier(fetcher=mock_404),
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(len(decision.blocking_results), 1)
        self.assertEqual(decision.blocking_results[0].package, "reqeusts")
        self.assertEqual(decision.blocking_results[0].risk_level, RiskLevel.CRITICAL)
        self.assertIn("requests", decision.reason)


class TestNotifierAndCLI(unittest.TestCase):
    def test_notifier_respects_env_disable_and_runner(self) -> None:
        called: list[list[str]] = []

        old_val = os.environ.get("SLOPGUARD_NO_NOTIFY")
        try:
            os.environ["SLOPGUARD_NO_NOTIFY"] = "1"
            self.assertFalse(
                send_desktop_notification("Title", "Body", runner=lambda cmd: called.append(cmd))
            )
            self.assertEqual(called, [])

            os.environ.pop("SLOPGUARD_NO_NOTIFY", None)
            ok = send_desktop_notification("Title", "Body", runner=lambda cmd: called.append(cmd))
            self.assertTrue(ok)
            self.assertEqual(len(called), 1)
        finally:
            if old_val is None:
                os.environ.pop("SLOPGUARD_NO_NOTIFY", None)
            else:
                os.environ["SLOPGUARD_NO_NOTIFY"] = old_val

    def test_cli_init_and_pip_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc = main(["init", tmp])
            self.assertEqual(rc, 0)
            hook_file = Path(tmp) / ".slopguard-hook.json"
            self.assertTrue(hook_file.exists())
            parsed = json.loads(hook_file.read_text(encoding="utf-8"))
            self.assertIn("hooks", parsed)

        rc_pip = main(["pip", "--offline", "--dry-run", "--no-notify", "install", "requests"])
        self.assertEqual(rc_pip, 0)


if __name__ == "__main__":
    unittest.main()
