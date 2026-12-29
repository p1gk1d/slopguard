"""Scanning orchestration engine for SlopGuard."""

from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from slopguard.extractors.base import BaseExtractor
from slopguard.extractors.python_deps import PythonDependencyExtractor
from slopguard.models import ExtractedDep, RiskLevel, VerificationResult
from slopguard.verifiers.base import BaseVerifier
from slopguard.verifiers.pypi import PyPIVerifier

_IGNORED_DIRS = frozenset(
    {".git", ".venv", "venv", "env", "__pycache__", "node_modules", ".pytest_cache", "dist", "build"}
)


class ScanEngine:
    """Coordinate file discovery, dependency extraction, and concurrent verification."""

    def __init__(
        self,
        extractors: list[BaseExtractor] | None = None,
        verifiers: dict[str, BaseVerifier] | None = None,
        max_workers: int = 5,
    ) -> None:
        self.extractors = extractors or [PythonDependencyExtractor()]
        self.verifiers = verifiers or {"pypi": PyPIVerifier()}
        self.max_workers = max(1, max_workers)

    def discover_files(self, target: Path) -> list[Path]:
        """Collect candidate files from a file or directory target."""
        if target.is_file():
            return [target]
        if not target.is_dir():
            return []

        files: list[Path] = []
        for path in target.rglob("*"):
            if any(part in _IGNORED_DIRS for part in path.parts):
                continue
            if path.is_file() and any(ext.can_handle(path) for ext in self.extractors):
                files.append(path)
        return sorted(files)

    def extract_all(self, target: Path) -> list[ExtractedDep]:
        """Extract all dependencies from target path."""
        deps: list[ExtractedDep] = []
        for file_path in self.discover_files(target):
            for extractor in self.extractors:
                if extractor.can_handle(file_path):
                    deps.extend(extractor.extract(file_path))
        return deps

    def scan(self, target: Path) -> list[VerificationResult]:
        """Extract and verify unique dependencies found under target."""
        extracted = self.extract_all(target)
        grouped_locations: dict[tuple[str, str], list[str]] = defaultdict(list)

        for dep in extracted:
            key = (dep.ecosystem, dep.normalized_name)
            loc = f"{dep.source_file}:{dep.line_number}" if dep.line_number else dep.source_file
            if loc not in grouped_locations[key]:
                grouped_locations[key].append(loc)

        keys = sorted(grouped_locations.keys())
        if not keys:
            return []

        def _verify_one(item: tuple[str, str]) -> VerificationResult:
            ecosystem, pkg_name = item
            verifier = self.verifiers.get(ecosystem)
            if verifier is None:
                res = VerificationResult(
                    package=pkg_name,
                    ecosystem=ecosystem,
                    exists=None,
                    risk_level=RiskLevel.UNKNOWN,
                    reasons=[f"No verifier registered for ecosystem '{ecosystem}'."],
                )
            else:
                res = verifier.verify(pkg_name)
            res.locations = grouped_locations[item]
            return res

        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            results = list(pool.map(_verify_one, keys))

        severity_order = {
            RiskLevel.CRITICAL: 0,
            RiskLevel.HIGH: 1,
            RiskLevel.MEDIUM: 2,
            RiskLevel.LOW: 3,
            RiskLevel.UNKNOWN: 4,
            RiskLevel.SAFE: 5,
        }
        results.sort(key=lambda r: (severity_order[r.risk_level], r.package))
        return results
