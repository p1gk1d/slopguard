"""Extractor registry for SlopGuard."""

from slopguard.extractors.base import BaseExtractor
from slopguard.extractors.python_deps import PythonDependencyExtractor

__all__ = ["BaseExtractor", "PythonDependencyExtractor"]
