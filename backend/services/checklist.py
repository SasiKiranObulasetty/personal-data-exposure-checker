"""Tailored privacy remediation checklist generator."""

from __future__ import annotations

from typing import Iterable

from backend.models import ChecklistItemOut

_CATEGORY_CHECKLIST: dict[str, list[ChecklistItemOut]] = {
    "API Keys & Secrets": [
        ChecklistItemOut(
            id="rem-rotate-keys",
            priority="P0",
            category="API Keys & Secrets",
            title="Revoke and rotate exposed API keys immediately",
            action="Invalidate detected sk-/ghp_/AIza/AKIA or private keys at the issuing provider before editing or deleting the text.",
            rationale="Publicly pasted tokens are often harvested by automated bots within minutes; redaction alone does not revoke active credentials.",
        ),
        ChecklistItemOut(
            id="rem-env-secrets",
            priority="P1",
            category="API Keys & Secrets",
            title="Move credentials into environment variables or a secret manager",
            action="Reference secrets via `.env` (git-ignored) or a vault rather than inline markdown, bios, or profile JSON.",
            rationale="Separating configuration from secrets prevents accidental leaks when sharing profiles or documentation.",
        ),
    ],
    "Credentials & Passwords": [
        ChecklistItemOut(
            id="rem-rotate-passwords",
            priority="P0",
            category="Credentials & Passwords",
            title="Change exposed passwords and eliminate password reuse",
            action="Replace any leaked password with a unique 16+ character passphrase stored in a password manager and enable MFA.",
            rationale="Exposed password fields in resumes, snippets, or configs enable credential-stuffing attacks across accounts.",
        ),
    ],
    "Government & National IDs": [
        ChecklistItemOut(
            id="rem-purge-gov-ids",
            priority="P0",
            category="Government & National IDs",
            title="Remove SSN, Aadhaar, and PAN identifiers from documents",
            action="Delete national tax/identity numbers from public resumes, bios, and JSON exports; provide them only over verified encrypted portals.",
            rationale="Government IDs cannot be rotated like API keys and create permanent identity-theft exposure.",
        ),
    ],
    "Contact PII": [
        ChecklistItemOut(
            id="rem-minimize-contact-pii",
            priority="P1",
            category="Contact PII",
            title="Use public contact aliases instead of personal phone/email",
            action="Replace direct mobile numbers and primary personal email addresses with a dedicated contact form or disposable forwarding alias.",
            rationale="Direct phone and email exposure increases targeted phishing, SIM-swapping, and data-broker aggregation.",
        ),
    ],
    "Local Filesystem Paths": [
        ChecklistItemOut(
            id="rem-sanitize-paths",
            priority="P2",
            category="Local Filesystem Paths",
            title="Normalize local filesystem paths to relative or symbolic placeholders",
            action="Replace `C:\\Users\\<user>\\...` or `/home/<user>/...` with `$HOME/...` or repository-relative paths.",
            rationale="Full local paths leak OS usernames, project directory structures, and workstation conventions.",
        ),
    ],
    "Network & Infrastructure": [
        ChecklistItemOut(
            id="rem-mask-ips",
            priority="P2",
            category="Network & Infrastructure",
            title="Redact internal and host IPv4 addresses from public text",
            action="Replace explicit IPv4s with RFC 5737 documentation placeholders (e.g., `192.0.2.10`) or hostnames.",
            rationale="Exposing internal subnets or bastion IP addresses assists reconnaissance.",
        ),
    ],
}

_BASELINE_HYGIENE: list[ChecklistItemOut] = [
    ChecklistItemOut(
        id="hygiene-least-disclosure",
        priority="P3",
        category="General Privacy Hygiene",
        title="Maintain minimum-necessary disclosure in public profiles",
        action="Keep bios and resumes limited to professional handle, role, and public portfolio links without raw contact or machine metadata.",
        rationale="Minimizing static PII reduces your attack surface across scrapers and AI training corpora.",
    ),
    ChecklistItemOut(
        id="hygiene-prepublish-scan",
        priority="P3",
        category="General Privacy Hygiene",
        title="Scan drafts before publishing to GitHub, LinkedIn, or Pastebin",
        action="Run text and JSON exports through a local privacy audit prior to committing or posting.",
        rationale="Catching accidental leaks pre-publish avoids permanent archival in git history or web caches.",
    ),
]


def build_remediation_checklist(categories: Iterable[str], severity_tier: str = "Clean") -> list[ChecklistItemOut]:
    """Return prioritized, deduplicated remediation checklist items for detected categories."""
    seen_ids: set[str] = set()
    items: list[ChecklistItemOut] = []

    for category in categories:
        for item in _CATEGORY_CHECKLIST.get(category, []):
            if item.id not in seen_ids:
                seen_ids.add(item.id)
                items.append(item)

    if not items or severity_tier in {"Clean", "Low", "Medium"}:
        for baseline in _BASELINE_HYGIENE:
            if baseline.id not in seen_ids:
                seen_ids.add(baseline.id)
                items.append(baseline)

    priority_rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    items.sort(key=lambda item: (priority_rank.get(item.priority, 9), item.id))
    return items
