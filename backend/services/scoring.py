"""Privacy exposure scoring and severity tier calculation."""

from __future__ import annotations

from collections import Counter
from typing import Sequence

SEVERITY_WEIGHTS: dict[str, tuple[int, int]] = {
    # (first_occurrence_points, repeat_occurrence_points)
    "Critical": (40, 20),
    "High": (22, 10),
    "Medium": (12, 6),
    "Low": (5, 3),
}


def compute_exposure_score(severities: Sequence[str]) -> tuple[int, str]:
    """Compute a 0-100 Privacy Exposure Score and severity tier.

    Clean inputs with zero findings always score 0 ('Clean').
    """
    if not severities:
        return 0, "Clean"

    counts = Counter(severities)
    total = 0
    for severity, count in counts.items():
        first_pts, repeat_pts = SEVERITY_WEIGHTS.get(severity, (5, 3))
        if count >= 1:
            total += first_pts + (count - 1) * repeat_pts

    score = min(100, total)
    return score, map_score_to_tier(score, has_critical=counts.get("Critical", 0) > 0)


def map_score_to_tier(score: int, has_critical: bool = False) -> str:
    """Map numeric exposure score (0-100) to human-readable severity tier."""
    if score <= 0:
        return "Clean"
    if has_critical and score < 50:
        # Any leaked secret/government ID elevates tier to at least High.
        return "High"
    if score < 25:
        return "Low"
    if score < 50:
        return "Medium"
    if score < 75:
        return "High"
    return "Critical"
