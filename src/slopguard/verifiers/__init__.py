"""Verifier registry for SlopGuard."""

from slopguard.verifiers.base import BaseVerifier
from slopguard.verifiers.pypi import PyPIVerifier

__all__ = ["BaseVerifier", "PyPIVerifier"]
