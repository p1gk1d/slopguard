"""Unit tests for PyPI verification and Slopsquatting heuristics."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone
from typing import Any

from slopguard.models import RiskLevel
from slopguard.verifiers.pypi import PyPIVerifier


class TestPyPIVerifier(unittest.TestCase):
    def test_popular_allowlist_passes_without_network(self) -> None:
        called = False

        def fail_fetcher(pkg: str, timeout: float) -> tuple[int, dict[str, Any] | None]:
            nonlocal called
            called = True
            return 500, None

        verifier = PyPIVerifier(fetcher=fail_fetcher)
        result = verifier.verify("requests")
        self.assertFalse(called)
        self.assertTrue(result.exists)
        self.assertEqual(result.risk_level, RiskLevel.SAFE)

    def test_non_existent_package_is_critical_with_suggestion(self) -> None:
        def mock_404(pkg: str, timeout: float) -> tuple[int, dict[str, Any] | None]:
            return 404, None

        verifier = PyPIVerifier(fetcher=mock_404)
        result = verifier.verify("reqeusts")
        self.assertFalse(result.exists)
        self.assertEqual(result.risk_level, RiskLevel.CRITICAL)
        self.assertIn("requests", result.suggestions)

    def test_suspicious_new_typosquat_package_flagged_high(self) -> None:
        now = datetime(2026, 12, 29, 0, 0, tzinfo=timezone.utc)

        def mock_suspicious(pkg: str, timeout: float) -> tuple[int, dict[str, Any] | None]:
            return 200, {
                "info": {
                    "version": "0.0.1",
                    "home_page": "",
                    "project_urls": {},
                },
                "releases": {
                    "0.0.1": [{"upload_time_iso_8601": "2026-12-25T10:00:00Z"}],
                },
            }

        verifier = PyPIVerifier(fetcher=mock_suspicious, now_utc=now)
        result = verifier.verify("requesst")
        self.assertTrue(result.exists)
        self.assertEqual(result.risk_level, RiskLevel.HIGH)
        self.assertIn("requests", result.suggestions)

    def test_established_package_with_repo_is_safe(self) -> None:
        now = datetime(2026, 12, 29, 0, 0, tzinfo=timezone.utc)

        def mock_legit(pkg: str, timeout: float) -> tuple[int, dict[str, Any] | None]:
            return 200, {
                "info": {
                    "version": "2.4.1",
                    "project_urls": {"Source": "https://github.com/example/cool-lib"},
                },
                "releases": {
                    "1.0.0": [{"upload_time_iso_8601": "2024-01-10T00:00:00Z"}],
                    "2.4.1": [{"upload_time_iso_8601": "2026-06-10T00:00:00Z"}],
                },
            }

        verifier = PyPIVerifier(fetcher=mock_legit, now_utc=now)
        result = verifier.verify("some-established-lib")
        self.assertTrue(result.exists)
        self.assertEqual(result.risk_level, RiskLevel.SAFE)


if __name__ == "__main__":
    unittest.main()
