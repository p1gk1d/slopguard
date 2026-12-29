"""Abstract base class for package registry verifiers."""

from __future__ import annotations

from abc import ABC, abstractmethod

from slopguard.models import VerificationResult


class BaseVerifier(ABC):
    """Interface for verifying dependencies against an external registry."""

    ecosystem: str = ""

    @abstractmethod
    def verify(self, package_name: str) -> VerificationResult:
        """Verify a normalized package name and return a VerificationResult."""
