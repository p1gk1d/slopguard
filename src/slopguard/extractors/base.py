"""Abstract base class for dependency extractors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from slopguard.models import ExtractedDep


class BaseExtractor(ABC):
    """Interface for extracting external dependencies from files."""

    ecosystem: str = ""

    @abstractmethod
    def can_handle(self, file_path: Path) -> bool:
        """Return True if this extractor can parse the given file."""

    @abstractmethod
    def extract(self, file_path: Path) -> list[ExtractedDep]:
        """Extract all external dependencies declared or imported in file_path."""
