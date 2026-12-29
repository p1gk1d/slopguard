"""Core data models for SlopGuard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class RiskLevel(str, Enum):
    """Risk severity assigned to a verified dependency."""

    SAFE = "safe"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"  # Confirmed non-existent / hallucinated package
    UNKNOWN = "unknown"  # Could not verify (e.g., offline or network error)


@dataclass(frozen=True)
class ExtractedDep:
    """A dependency reference extracted from a source or manifest file."""

    name: str
    ecosystem: str  # e.g., "pypi", "npm", "cargo"
    source_file: str
    line_number: int = 0
    raw_spec: str = ""

    @property
    def normalized_name(self) -> str:
        """Return PEP 503-style normalized package name."""
        return self.name.lower().replace("_", "-").strip()


@dataclass
class VerificationResult:
    """Outcome of verifying a single dependency against its official registry."""

    package: str
    ecosystem: str
    exists: bool | None
    risk_level: RiskLevel
    reasons: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    locations: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification result to a JSON-friendly dictionary."""
        return {
            "package": self.package,
            "ecosystem": self.ecosystem,
            "exists": self.exists,
            "risk_level": self.risk_level.value,
            "reasons": self.reasons,
            "suggestions": self.suggestions,
            "locations": self.locations,
            "metadata": self.metadata,
        }
