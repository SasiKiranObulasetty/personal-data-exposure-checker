"""Core privacy audit orchestration and sanitized history persistence."""

from __future__ import annotations

import copy
import json
from collections import Counter
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session, selectinload

from backend.models import (
    AuditFinding,
    AuditHistoryDetail,
    AuditHistorySummary,
    AuditRecord,
    AuditResponse,
    FindingOut,
    ProfileAuditRequest,
    TextAuditRequest,
    utc_now,
)
from backend.services.checklist import build_remediation_checklist
from backend.services.patterns import DETECTION_RULES, SENSITIVE_PROFILE_KEY_RULES
from backend.services.sanitizer import (
    MatchedSpan,
    apply_redactions,
    build_safe_preview,
    hash_input,
    mask_sensitive_value,
    resolve_overlapping_spans,
)
from backend.services.scoring import compute_exposure_score


def _scan_text_spans(text: str) -> list[MatchedSpan]:
    """Run all pattern detection rules against a single string and resolve overlaps."""
    raw_spans: list[MatchedSpan] = []

    for rule in DETECTION_RULES:
        for match in rule.pattern.finditer(text):
            group_idx = rule.capture_group
            matched_value = match.group(group_idx)
            start, end = match.span(group_idx)
            if not matched_value or start < 0 or end <= start:
                continue
            if rule.validator and not rule.validator(matched_value):
                continue

            raw_spans.append(
                MatchedSpan(
                    start=start,
                    end=end,
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    redaction_tag=rule.redaction_tag,
                    remediation_tip=rule.remediation_tip,
                    priority=rule.priority,
                    masked_value=mask_sensitive_value(matched_value, rule.category),
                )
            )

    return resolve_overlapping_spans(raw_spans)


def _scan_leaf_string(
    value: str,
    field_path: str,
    key_name: str | None = None,
) -> tuple[str, list[FindingOut]]:
    """Scan a string (with optional JSON key context) and return (redacted_str, findings)."""
    spans = _scan_text_spans(value)
    findings: list[FindingOut] = []

    if spans:
        redacted = apply_redactions(value, spans)
        for span in spans:
            findings.append(
                FindingOut(
                    rule_id=span.rule_id,
                    category=span.category,
                    severity=span.severity,
                    field_path=field_path,
                    masked_value=span.masked_value,
                    redaction_tag=span.redaction_tag,
                    remediation_tip=span.remediation_tip,
                    start_offset=span.start,
                    end_offset=span.end,
                )
            )
        return redacted, findings

    # Key-context fallback for structured JSON profiles (e.g., {"password": "my-value"}).
    if key_name and value.strip():
        for key_pattern, rule_id, category, severity, redaction_tag, tip in SENSITIVE_PROFILE_KEY_RULES:
            if key_pattern.search(key_name):
                masked = mask_sensitive_value(value, category)
                findings.append(
                    FindingOut(
                        rule_id=rule_id,
                        category=category,
                        severity=severity,
                        field_path=field_path,
                        masked_value=masked,
                        redaction_tag=redaction_tag,
                        remediation_tip=tip,
                        start_offset=0,
                        end_offset=len(value),
                    )
                )
                return redaction_tag, findings

    return value, findings


def _traverse_and_redact_profile(
    node: Any,
    field_path: str = "",
    key_name: str | None = None,
) -> tuple[Any, list[FindingOut]]:
    """Recursively scan and redact JSON profile nodes without mutating caller input."""
    if isinstance(node, dict):
        redacted_obj: dict[str, Any] = {}
        all_findings: list[FindingOut] = []
        for k, v in node.items():
            key_str = str(k)
            child_path = f"{field_path}.{key_str}" if field_path else key_str
            # Also check if key name itself contains PII (rare, e.g., email used as dict key)
            redacted_child, child_findings = _traverse_and_redact_profile(
                v, field_path=child_path, key_name=key_str
            )
            redacted_obj[key_str] = redacted_child
            all_findings.extend(child_findings)
        return redacted_obj, all_findings

    if isinstance(node, list):
        redacted_list: list[Any] = []
        all_findings = []
        for idx, item in enumerate(node):
            child_path = f"{field_path}[{idx}]"
            redacted_item, child_findings = _traverse_and_redact_profile(
                item, field_path=child_path, key_name=key_name
            )
            redacted_list.append(redacted_item)
            all_findings.extend(child_findings)
        return redacted_list, all_findings

    if isinstance(node, str):
        return _scan_leaf_string(node, field_path=field_path or "root", key_name=key_name)

    # Primitive non-string values (numbers, bools, None) are copied safely.
    return copy.deepcopy(node), []


def _persist_sanitized_audit(
    db: Session,
    *,
    source_type: str,
    input_label: str,
    input_sha256: str,
    char_count: int,
    exposure_score: int,
    severity_tier: str,
    redacted_text: str,
    findings: list[FindingOut],
) -> AuditRecord:
    """Persist ONLY sanitized/masked findings and redacted preview to SQLite."""
    record = AuditRecord(
        source_type=source_type,
        input_label=input_label,
        input_sha256=input_sha256,
        char_count=char_count,
        exposure_score=exposure_score,
        severity_tier=severity_tier,
        finding_count=len(findings),
        redacted_preview=build_safe_preview(redacted_text),
        created_at=utc_now(),
    )
    for finding in findings:
        record.findings.append(
            AuditFinding(
                rule_id=finding.rule_id,
                category=finding.category,
                severity=finding.severity,
                field_path=finding.field_path,
                masked_value=finding.masked_value,
                redaction_tag=finding.redaction_tag,
                remediation_tip=finding.remediation_tip,
            )
        )

    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def _build_audit_response(
    *,
    audit_id: int | None,
    source_type: str,
    input_label: str,
    input_sha256: str,
    char_count: int,
    redacted_text: str,
    redacted_profile: dict[str, Any] | None,
    findings: list[FindingOut],
    stored_in_history: bool,
    created_at,
) -> AuditResponse:
    """Assemble standardized AuditResponse with score, breakdowns, and checklist."""
    severities = [f.severity for f in findings]
    exposure_score, severity_tier = compute_exposure_score(severities)
    category_counts = dict(Counter(f.category for f in findings))
    severity_counts = dict(Counter(severities))
    checklist = build_remediation_checklist(category_counts.keys(), severity_tier=severity_tier)

    return AuditResponse(
        audit_id=audit_id,
        source_type=source_type,
        input_label=input_label,
        input_sha256=input_sha256,
        char_count=char_count,
        exposure_score=exposure_score,
        severity_tier=severity_tier,
        finding_count=len(findings),
        category_breakdown=category_counts,
        severity_breakdown=severity_counts,
        redacted_text=redacted_text,
        redacted_profile=redacted_profile,
        findings=findings,
        checklist=checklist,
        stored_in_history=stored_in_history,
        created_at=created_at,
    )


def run_text_audit(payload: TextAuditRequest, db: Session) -> AuditResponse:
    """Scan raw text, markdown, bio, or resume content for exposed PII and secrets."""
    redacted_text, findings = _scan_leaf_string(payload.content, field_path="body")
    digest = hash_input(payload.content)
    char_count = len(payload.content)
    exposure_score, severity_tier = compute_exposure_score([f.severity for f in findings])
    now = utc_now()

    audit_id: int | None = None
    stored = False
    if payload.save_history:
        record = _persist_sanitized_audit(
            db,
            source_type=payload.source_type,
            input_label=payload.label,
            input_sha256=digest,
            char_count=char_count,
            exposure_score=exposure_score,
            severity_tier=severity_tier,
            redacted_text=redacted_text,
            findings=findings,
        )
        audit_id = record.id
        now = record.created_at
        stored = True

    return _build_audit_response(
        audit_id=audit_id,
        source_type=payload.source_type,
        input_label=payload.label,
        input_sha256=digest,
        char_count=char_count,
        redacted_text=redacted_text,
        redacted_profile=None,
        findings=findings,
        stored_in_history=stored,
        created_at=now,
    )


def run_profile_audit(payload: ProfileAuditRequest, db: Session) -> AuditResponse:
    """Scan structured profile JSON recursively for exposed PII and secrets."""
    canonical_raw = json.dumps(payload.profile, sort_keys=True, ensure_ascii=False)
    digest = hash_input(canonical_raw)
    char_count = len(canonical_raw)

    redacted_profile, findings = _traverse_and_redact_profile(payload.profile)
    redacted_text = json.dumps(redacted_profile, indent=2, ensure_ascii=False)
    exposure_score, severity_tier = compute_exposure_score([f.severity for f in findings])
    now = utc_now()

    audit_id: int | None = None
    stored = False
    if payload.save_history:
        record = _persist_sanitized_audit(
            db,
            source_type="profile",
            input_label=payload.label,
            input_sha256=digest,
            char_count=char_count,
            exposure_score=exposure_score,
            severity_tier=severity_tier,
            redacted_text=redacted_text,
            findings=findings,
        )
        audit_id = record.id
        now = record.created_at
        stored = True

    return _build_audit_response(
        audit_id=audit_id,
        source_type="profile",
        input_label=payload.label,
        input_sha256=digest,
        char_count=char_count,
        redacted_text=redacted_text,
        redacted_profile=redacted_profile,
        findings=findings,
        stored_in_history=stored,
        created_at=now,
    )


def list_audit_history(db: Session, limit: int = 50, offset: int = 0) -> list[AuditHistorySummary]:
    """Return recent sanitized audit summaries ordered newest-first."""
    stmt = (
        select(AuditRecord)
        .order_by(desc(AuditRecord.created_at), desc(AuditRecord.id))
        .limit(limit)
        .offset(offset)
    )
    records = db.scalars(stmt).all()
    return [AuditHistorySummary.model_validate(rec) for rec in records]


def get_audit_detail(db: Session, audit_id: int) -> AuditHistoryDetail | None:
    """Fetch a single sanitized audit record with its masked findings and checklist."""
    stmt = (
        select(AuditRecord)
        .options(selectinload(AuditRecord.findings))
        .where(AuditRecord.id == audit_id)
    )
    record = db.scalars(stmt).first()
    if record is None:
        return None

    findings = [FindingOut.model_validate(f) for f in record.findings]
    categories = list({f.category for f in findings})
    checklist = build_remediation_checklist(categories, severity_tier=record.severity_tier)

    return AuditHistoryDetail(
        id=record.id,
        source_type=record.source_type,
        input_label=record.input_label,
        input_sha256=record.input_sha256,
        char_count=record.char_count,
        exposure_score=record.exposure_score,
        severity_tier=record.severity_tier,
        finding_count=record.finding_count,
        redacted_preview=record.redacted_preview,
        created_at=record.created_at,
        findings=findings,
        checklist=checklist,
    )


def delete_audit_record(db: Session, audit_id: int) -> bool:
    """Delete a stored audit record by ID. Returns True if deleted, False if missing."""
    record = db.get(AuditRecord, audit_id)
    if record is None:
        return False
    db.delete(record)
    db.commit()
    return True
