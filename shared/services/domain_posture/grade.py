"""A letter grade for a zone's mail security, read off its posture checks."""

from __future__ import annotations

from collections.abc import Iterable

from shared.definitions.domain_posture import (
    CHECK_BY_KEY,
    SPOOFABLE_KEYS,
    PostureCheck,
    PostureGroup,
)
from shared.definitions.interest import TONE_WARNING

_WARNING_COST = 15
_INFO_COST = 4
_ZONE_INFO_COST = 2
_BANDS: tuple[tuple[int, str], ...] = ((90, "A"), (75, "B"), (60, "C"), (40, "D"))
_NO_AUTH = {PostureCheck.SPF_MISSING.value, PostureCheck.DMARC_MISSING.value}


def mail_score(issues: Iterable[str]) -> tuple[int, str]:
    """(0 to 100, A to F). Anyone able to send as the zone caps it at D, both gaps at F."""
    found = set(issues)
    score = 100
    for key in found:
        spec = CHECK_BY_KEY.get(key)
        if spec is None:
            continue
        if spec.tone == TONE_WARNING:
            score -= _WARNING_COST
        elif spec.group == PostureGroup.ZONE.value:
            score -= _ZONE_INFO_COST
        else:
            score -= _INFO_COST
    score = max(0, score)
    letter = next((g for floor, g in _BANDS if score >= floor), "F")
    if found >= _NO_AUTH:
        return min(score, 39), "F"
    if found & set(SPOOFABLE_KEYS) and letter in ("A", "B", "C"):
        return min(score, 59), "D"
    return score, letter
