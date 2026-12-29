"""Terminal and JSON reporters for SlopGuard results."""

from __future__ import annotations

import json
from collections import Counter

from slopguard.models import RiskLevel, VerificationResult

_BADGES = {
    RiskLevel.CRITICAL: "[X CRITICAL]",
    RiskLevel.HIGH: "[! HIGH]    ",
    RiskLevel.MEDIUM: "[! MEDIUM]  ",
    RiskLevel.LOW: "[i LOW]     ",
    RiskLevel.UNKNOWN: "[? UNKNOWN] ",
    RiskLevel.SAFE: "[OK SAFE]   ",
}

_COLORS = {
    RiskLevel.CRITICAL: "\033[91m",  # Red
    RiskLevel.HIGH: "\033[91m",      # Red
    RiskLevel.MEDIUM: "\033[93m",    # Yellow
    RiskLevel.LOW: "\033[36m",       # Cyan
    RiskLevel.UNKNOWN: "\033[90m",   # Gray
    RiskLevel.SAFE: "\033[92m",      # Green
}
_RESET = "\033[0m"


def render_json(results: list[VerificationResult]) -> str:
    """Render verification results as formatted JSON."""
    counts = Counter(r.risk_level.value for r in results)
    payload = {
        "summary": {
            "total": len(results),
            "counts": dict(counts),
        },
        "results": [r.to_dict() for r in results],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_text(results: list[VerificationResult], use_color: bool = True) -> str:
    """Render verification results as a concise human-readable terminal report."""
    if not results:
        return "SlopGuard: No dependencies found in target. Everything looks clean."

    lines: list[str] = ["SlopGuard Dependency Verification Report", "=" * 44]
    for item in results:
        badge = _BADGES[item.risk_level]
        if use_color:
            badge = f"{_COLORS[item.risk_level]}{badge}{_RESET}"
        lines.append(f"{badge} {item.package} ({item.ecosystem})")
        for reason in item.reasons:
            lines.append(f"             - {reason}")
        if item.suggestions:
            lines.append(
                f"             - Did you mean: {', '.join(item.suggestions)}? "
                f"(Try: pip install {item.suggestions[0]})"
            )
        if item.locations:
            shown = ", ".join(item.locations[:3])
            extra = f" (+{len(item.locations) - 3} more)" if len(item.locations) > 3 else ""
            lines.append(f"             - Found in: {shown}{extra}")

    counts = Counter(r.risk_level for r in results)
    lines.append("-" * 44)
    lines.append(
        f"Summary: {len(results)} checked | "
        f"{counts[RiskLevel.CRITICAL]} critical | "
        f"{counts[RiskLevel.HIGH]} high | "
        f"{counts[RiskLevel.MEDIUM]} medium | "
        f"{counts[RiskLevel.SAFE]} safe"
    )
    return "\n".join(lines)
