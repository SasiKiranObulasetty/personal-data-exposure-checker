"""Masking, span deduplication, and redaction helpers.

Guarantees that raw matched values are transformed into irreversible masked previews
and replaced in redacted outputs before anything is returned or persisted.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass


@dataclass(frozen=True)
class MatchedSpan:
    """Internal representation of a matched span before raw value is discarded."""

    start: int
    end: int
    rule_id: str
    category: str
    severity: str
    redaction_tag: str
    remediation_tip: str
    priority: int
    masked_value: str


def hash_input(raw_text: str) -> str:
    """Compute a one-way SHA-256 hex digest of user input for audit traceability."""
    return hashlib.sha256(raw_text.encode("utf-8")).hexdigest()


def mask_sensitive_value(raw_value: str, category: str) -> str:
    """Create an irreversible masked preview of a matched value.

    Never returns the full raw string. For short strings, masks completely.
    """
    value = raw_value.strip()
    if not value:
        return "****"

    if category == "Contact PII" and "@" in value:
        local, _, domain = value.partition("@")
        masked_local = f"{local[0]}***" if len(local) > 1 else "***"
        domain_parts = domain.split(".")
        if len(domain_parts) >= 2:
            dom_head = domain_parts[0]
            masked_dom = f"{dom_head[0]}***" if len(dom_head) > 1 else "***"
            return f"{masked_local}@{masked_dom}.{'.'.join(domain_parts[1:])}"
        return f"{masked_local}@***"

    if category == "Local Filesystem Paths":
        sep = "\\" if "\\" in value else "/"
        segments = [seg for seg in value.split(sep) if seg]
        if len(segments) >= 3:
            return f"{segments[0]}{sep}****{sep}{segments[-1][:3]}***"
        if len(segments) == 2:
            return f"{segments[0]}{sep}****"
        return "****"

    if category == "Credentials & Passwords":
        # Never leak middle characters or exact length of passwords.
        return "********" if len(value) <= 8 else f"{value[:1]}*******"

    if len(value) <= 6:
        return "*" * len(value)
    if len(value) <= 10:
        return f"{value[:2]}****{value[-1:]}"
    return f"{value[:4]}****...****{value[-3:]}"


def resolve_overlapping_spans(spans: list[MatchedSpan]) -> list[MatchedSpan]:
    """Select non-overlapping spans, preferring higher rule priority and longer spans."""
    if not spans:
        return []

    ordered = sorted(
        spans,
        key=lambda s: (-s.priority, -(s.end - s.start), s.start),
    )
    accepted: list[MatchedSpan] = []
    for candidate in ordered:
        overlaps = any(
            not (candidate.end <= existing.start or candidate.start >= existing.end)
            for existing in accepted
        )
        if not overlaps:
            accepted.append(candidate)

    return sorted(accepted, key=lambda s: s.start)


def apply_redactions(raw_text: str, spans: list[MatchedSpan]) -> str:
    """Replace matched spans in raw_text with their redaction_tag."""
    if not spans:
        return raw_text

    parts: list[str] = []
    cursor = 0
    for span in sorted(spans, key=lambda s: s.start):
        if span.start < cursor:
            continue
        parts.append(raw_text[cursor : span.start])
        parts.append(span.redaction_tag)
        cursor = span.end
    parts.append(raw_text[cursor:])
    return "".join(parts)


def build_safe_preview(redacted_text: str, max_chars: int = 320) -> str:
    """Truncate already-redacted text for compact audit history display."""
    cleaned = " ".join(redacted_text.split())
    if len(cleaned) <= max_chars:
        return cleaned
    return f"{cleaned[: max_chars - 3]}..."
