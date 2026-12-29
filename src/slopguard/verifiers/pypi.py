"""PyPI existence and Slopsquatting heuristic verifier."""

from __future__ import annotations

import difflib
import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable

from slopguard.data.popular_pypi import POPULAR_PYPI_PACKAGES
from slopguard.models import RiskLevel, VerificationResult
from slopguard.verifiers.base import BaseVerifier

PYPI_JSON_URL = "https://pypi.org/pypi/{package}/json"
_REPO_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")


def _levenshtein_distance(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def find_similar_popular_packages(package_name: str, limit: int = 3) -> list[str]:
    """Suggest close popular PyPI packages for potential hallucinations or typos."""
    normalized = package_name.lower().replace("_", "-")
    return difflib.get_close_matches(normalized, sorted(POPULAR_PYPI_PACKAGES), n=limit, cutoff=0.72)


class PyPIVerifier(BaseVerifier):
    """Verify Python packages against the official PyPI JSON API."""

    ecosystem = "pypi"

    def __init__(
        self,
        timeout: float = 8.0,
        offline: bool = False,
        fetcher: Callable[[str, float], tuple[int, dict[str, Any] | None]] | None = None,
        now_utc: datetime | None = None,
    ) -> None:
        self.timeout = timeout
        self.offline = offline
        self._fetcher = fetcher or self._default_fetch
        self._now_utc = now_utc

    def verify(self, package_name: str) -> VerificationResult:
        normalized = package_name.lower().replace("_", "-").strip()

        if normalized in POPULAR_PYPI_PACKAGES:
            return VerificationResult(
                package=normalized,
                ecosystem=self.ecosystem,
                exists=True,
                risk_level=RiskLevel.SAFE,
                reasons=["Matched curated popular PyPI allowlist."],
            )

        if self.offline:
            suggestions = find_similar_popular_packages(normalized)
            return VerificationResult(
                package=normalized,
                ecosystem=self.ecosystem,
                exists=None,
                risk_level=RiskLevel.UNKNOWN,
                reasons=["Offline mode enabled; skipped live PyPI query."],
                suggestions=suggestions,
            )

        status, payload = self._fetcher(normalized, self.timeout)

        if status == 404:
            suggestions = find_similar_popular_packages(normalized)
            return VerificationResult(
                package=normalized,
                ecosystem=self.ecosystem,
                exists=False,
                risk_level=RiskLevel.CRITICAL,
                reasons=["Package does not exist on PyPI (likely AI hallucination)."],
                suggestions=suggestions,
            )

        if status != 200 or payload is None:
            return VerificationResult(
                package=normalized,
                ecosystem=self.ecosystem,
                exists=None,
                risk_level=RiskLevel.UNKNOWN,
                reasons=[f"Unable to verify on PyPI (HTTP status: {status})."],
            )

        return self._evaluate_slopsquatting_risk(normalized, payload)

    def _evaluate_slopsquatting_risk(
        self,
        package_name: str,
        payload: dict[str, Any],
    ) -> VerificationResult:
        """Compute heuristic slopsquatting risk from public PyPI metadata."""
        info = payload.get("info", {}) or {}
        releases = payload.get("releases", {}) or {}

        score = 0
        reasons: list[str] = []
        suggestions = find_similar_popular_packages(package_name)

        # 1. Check package age from earliest release upload timestamp.
        age_days = self._compute_package_age_days(releases)
        if age_days is not None and age_days < 30:
            score += 2
            reasons.append(f"Very new package (first published {age_days} days ago).")

        # 2. Check release count and early version patterns (e.g. single 0.0.1 release).
        version = str(info.get("version", ""))
        release_count = len([v for v, files in releases.items() if files])
        if release_count <= 1 and version.startswith(("0.0.", "0.1.0")):
            score += 1
            reasons.append(f"Single early release ({version or 'unknown'}).")

        # 3. Check whether a public source code repository URL is linked.
        if not self._has_source_repo(info):
            score += 1
            reasons.append("No public source repository link (GitHub/GitLab/etc.) found.")

        # 4. Check typosquatting proximity to a widely used package name.
        close_typos = [
            cand for cand in suggestions if 0 < _levenshtein_distance(package_name, cand) <= 2
        ]
        if close_typos:
            score += 2
            reasons.append(
                f"Name closely resembles popular package(s): {', '.join(close_typos)}."
            )

        if score >= 4:
            risk = RiskLevel.HIGH
        elif score >= 2:
            risk = RiskLevel.MEDIUM
        elif score == 1:
            risk = RiskLevel.LOW
        else:
            risk = RiskLevel.SAFE
            reasons.append("Verified on PyPI with normal package signals.")

        return VerificationResult(
            package=package_name,
            ecosystem=self.ecosystem,
            exists=True,
            risk_level=risk,
            reasons=reasons,
            suggestions=close_typos if risk in (RiskLevel.MEDIUM, RiskLevel.HIGH) else [],
            metadata={
                "version": version,
                "release_count": release_count,
                "age_days": age_days,
                "risk_score": score,
            },
        )

    def _compute_package_age_days(self, releases: dict[str, Any]) -> int | None:
        earliest: datetime | None = None
        for files in releases.values():
            if not isinstance(files, list):
                continue
            for item in files:
                ts = item.get("upload_time_iso_8601") or item.get("upload_time")
                if not isinstance(ts, str):
                    continue
                try:
                    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    if earliest is None or dt < earliest:
                        earliest = dt
                except ValueError:
                    continue
        if earliest is None:
            return None
        now = self._now_utc or datetime.now(timezone.utc)
        return max(0, (now - earliest).days)

    @staticmethod
    def _has_source_repo(info: dict[str, Any]) -> bool:
        urls: list[str] = []
        home_page = info.get("home_page")
        if isinstance(home_page, str):
            urls.append(home_page)
        project_urls = info.get("project_urls")
        if isinstance(project_urls, dict):
            urls.extend(v for v in project_urls.values() if isinstance(v, str))
        return any(any(host in url.lower() for host in _REPO_HOSTS) for url in urls)

    @staticmethod
    def _default_fetch(package_name: str, timeout: float) -> tuple[int, dict[str, Any] | None]:
        url = PYPI_JSON_URL.format(package=package_name)
        req = urllib.request.Request(url, headers={"User-Agent": "SlopGuard/0.1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return resp.status, data
        except urllib.error.HTTPError as exc:
            return exc.code, None
        except Exception:
            return 0, None
