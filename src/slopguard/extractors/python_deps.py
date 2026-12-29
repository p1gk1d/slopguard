"""Python dependency extractor supporting requirements.txt, pyproject.toml, and .py AST."""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

from slopguard.data.popular_pypi import IMPORT_TO_PYPI_MAP
from slopguard.extractors.base import BaseExtractor
from slopguard.models import ExtractedDep

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

# Matches the package name at the start of a PEP 508 requirement string.
_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")

_STDLIB_NAMES: frozenset[str] = getattr(sys, "stdlib_module_names", frozenset()) | frozenset(
    {"__future__", "builtins", "typing_extensions"}
)


def parse_requirement_name(line: str) -> str | None:
    """Extract a package name from a single PEP 508 requirement line."""
    stripped = line.split("#", 1)[0].strip()
    if not stripped:
        return None
    # Skip pip options (-r, -e, --index-url) and direct VCS/URL installs.
    if stripped.startswith(("-", "git+", "http://", "https://", "file://", ".", "/")):
        return None
    match = _REQ_NAME_RE.match(stripped)
    if not match:
        return None
    return match.group(1)


class PythonDependencyExtractor(BaseExtractor):
    """Extract Python dependencies from manifest files and Python source files."""

    ecosystem = "pypi"

    def __init__(self, include_source_imports: bool = False) -> None:
        self.include_source_imports = include_source_imports

    def can_handle(self, file_path: Path) -> bool:
        name = file_path.name.lower()
        if name == "pyproject.toml":
            return True
        if name.startswith("requirements") and name.endswith(".txt"):
            return True
        if self.include_source_imports and file_path.suffix.lower() == ".py":
            return True
        return False

    def extract(self, file_path: Path) -> list[ExtractedDep]:
        name = file_path.name.lower()
        if name == "pyproject.toml":
            return self._extract_pyproject(file_path)
        if name.startswith("requirements") and name.endswith(".txt"):
            return self._extract_requirements(file_path)
        if file_path.suffix.lower() == ".py":
            return self._extract_python_imports(file_path)
        return []

    def _extract_requirements(self, file_path: Path) -> list[ExtractedDep]:
        deps: list[ExtractedDep] = []
        text = file_path.read_text(encoding="utf-8", errors="ignore")
        for lineno, line in enumerate(text.splitlines(), start=1):
            pkg = parse_requirement_name(line)
            if pkg:
                deps.append(
                    ExtractedDep(
                        name=pkg,
                        ecosystem=self.ecosystem,
                        source_file=str(file_path),
                        line_number=lineno,
                        raw_spec=line.strip(),
                    )
                )
        return deps

    def _extract_pyproject(self, file_path: Path) -> list[ExtractedDep]:
        deps: list[ExtractedDep] = []
        if tomllib is None:
            return self._extract_pyproject_fallback(file_path)

        raw = file_path.read_bytes()
        try:
            data = tomllib.loads(raw.decode("utf-8", errors="ignore"))
        except Exception:
            return deps

        project = data.get("project", {})
        dep_specs: list[str] = []
        if isinstance(project.get("dependencies"), list):
            dep_specs.extend(s for s in project["dependencies"] if isinstance(s, str))

        optional = project.get("optional-dependencies", {})
        if isinstance(optional, dict):
            for group_deps in optional.values():
                if isinstance(group_deps, list):
                    dep_specs.extend(s for s in group_deps if isinstance(s, str))

        for spec in dep_specs:
            pkg = parse_requirement_name(spec)
            if pkg:
                deps.append(
                    ExtractedDep(
                        name=pkg,
                        ecosystem=self.ecosystem,
                        source_file=str(file_path),
                        raw_spec=spec.strip(),
                    )
                )
        return deps

    def _extract_pyproject_fallback(self, file_path: Path) -> list[ExtractedDep]:
        """Minimal regex fallback for Python 3.10 when tomllib is unavailable."""
        deps: list[ExtractedDep] = []
        text = file_path.read_text(encoding="utf-8", errors="ignore")
        in_deps = False
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("dependencies") and "[" in stripped:
                in_deps = True
                if "]" in stripped:
                    in_deps = False
                continue
            if in_deps:
                if "]" in stripped:
                    in_deps = False
                    continue
                cleaned = stripped.strip("\",' ")
                pkg = parse_requirement_name(cleaned)
                if pkg:
                    deps.append(
                        ExtractedDep(
                            name=pkg,
                            ecosystem=self.ecosystem,
                            source_file=str(file_path),
                            line_number=lineno,
                            raw_spec=cleaned,
                        )
                    )
        return deps

    def _extract_python_imports(self, file_path: Path) -> list[ExtractedDep]:
        deps: list[ExtractedDep] = []
        text = file_path.read_text(encoding="utf-8", errors="ignore")
        try:
            tree = ast.parse(text, filename=str(file_path))
        except SyntaxError:
            return deps

        for node in ast.walk(tree):
            root_module: str | None = None
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_module = alias.name.split(".", 1)[0]
                    self._append_import(deps, root_module, file_path, node.lineno)
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    root_module = node.module.split(".", 1)[0]
                    self._append_import(deps, root_module, file_path, node.lineno)
        return deps

    def _append_import(
        self,
        deps: list[ExtractedDep],
        module_name: str,
        file_path: Path,
        lineno: int,
    ) -> None:
        if not module_name or module_name in _STDLIB_NAMES or module_name.startswith("_"):
            return
        mapped = IMPORT_TO_PYPI_MAP.get(module_name, module_name)
        deps.append(
            ExtractedDep(
                name=mapped,
                ecosystem=self.ecosystem,
                source_file=str(file_path),
                line_number=lineno,
                raw_spec=f"import {module_name}",
            )
        )
