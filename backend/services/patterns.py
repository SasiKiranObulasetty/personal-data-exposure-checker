"""Pattern catalog and detection rules for PII, credentials, and local path leaks."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class DetectionRule:
    """Definition of a single privacy/secret detection rule."""

    rule_id: str
    category: str
    severity: str  # Low | Medium | High | Critical
    redaction_tag: str
    pattern: re.Pattern[str]
    remediation_tip: str
    priority: int  # Higher wins when spans overlap
    capture_group: int = 0
    validator: Callable[[str], bool] | None = None


def _valid_sk_token(token: str) -> bool:
    """Avoid flagging ordinary hyphenated lowercase slugs like 'sk-networking-guide'."""
    suffix = token.split("-", 1)[1] if "-" in token else token
    has_digit = any(ch.isdigit() for ch in suffix)
    has_upper = any(ch.isupper() for ch in suffix)
    return has_digit or (has_upper and len(suffix) >= 14)


def _valid_ipv4(ip: str) -> bool:
    """Filter out obvious non-host placeholders only if needed; keep valid IPv4s."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    # Ignore 0.0.0.0 as a non-identifying bind placeholder? Actually still flag or allow 0.0.0.0?
    # Let's flag real-looking IPv4s including private 10.x, 192.168.x, 172.16-31.x and public IPs.
    return all(0 <= int(p) <= 255 for p in parts)


def _valid_phone(candidate: str) -> bool:
    """Ensure phone candidate has 10 to 15 digits so dates/short numbers are excluded."""
    digits = [ch for ch in candidate if ch.isdigit()]
    return 10 <= len(digits) <= 15


DETECTION_RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="SECRET_PRIVATE_KEY_HEADER",
        category="API Keys & Secrets",
        severity="Critical",
        redaction_tag="[REDACTED_PRIVATE_KEY]",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        remediation_tip="Remove PEM private keys immediately, rotate the compromised keypair, and store keys in a vault or hardware keystore.",
        priority=100,
    ),
    DetectionRule(
        rule_id="SECRET_OPENAI_STRIPE_SK",
        category="API Keys & Secrets",
        severity="Critical",
        redaction_tag="[REDACTED_API_KEY]",
        pattern=re.compile(r"\bsk-(?:proj-|live-|test-|svcacct-)?[A-Za-z0-9_-]{12,}\b"),
        remediation_tip="Revoke and rotate this `sk-` API key immediately from your provider dashboard and load replacements via environment variables.",
        priority=95,
        validator=_valid_sk_token,
    ),
    DetectionRule(
        rule_id="SECRET_GITHUB_TOKEN",
        category="API Keys & Secrets",
        severity="Critical",
        redaction_tag="[REDACTED_GITHUB_TOKEN]",
        pattern=re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        remediation_tip="Revoke the leaked GitHub Personal Access Token under GitHub Developer Settings and use fine-grained, short-lived tokens.",
        priority=95,
    ),
    DetectionRule(
        rule_id="SECRET_GOOGLE_AIZA_KEY",
        category="API Keys & Secrets",
        severity="Critical",
        redaction_tag="[REDACTED_GOOGLE_API_KEY]",
        pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
        remediation_tip="Regenerate the Google API key (`AIza...`) in Google Cloud Console and enforce HTTP referrer or IP/API restrictions.",
        priority=95,
    ),
    DetectionRule(
        rule_id="SECRET_AWS_ACCESS_KEY",
        category="API Keys & Secrets",
        severity="Critical",
        redaction_tag="[REDACTED_AWS_KEY]",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        remediation_tip="Deactivate and rotate the exposed AWS IAM access key immediately and check CloudTrail for unauthorized usage.",
        priority=95,
    ),
    DetectionRule(
        rule_id="SECRET_PASSWORD_ASSIGNMENT",
        category="Credentials & Passwords",
        severity="Critical",
        redaction_tag="[REDACTED_PASSWORD]",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|pwd|passphrase|db_password|admin_password|client_secret|api_secret|secret_key|auth_token)\b"
            r"[\s\"']*[:=][\s\"']*([^\s\"',;}{`\r\n]{4,})"
        ),
        remediation_tip="Strip hardcoded password/secret assignments from bios, configs, and profiles; rotate the credential and use a secrets manager.",
        priority=90,
        capture_group=1,
    ),
    DetectionRule(
        rule_id="GOV_ID_SSN_LIKE",
        category="Government & National IDs",
        severity="Critical",
        redaction_tag="[REDACTED_SSN]",
        pattern=re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        remediation_tip="Never publish SSN-format tax/national identifiers in resumes, profiles, or public documents.",
        priority=85,
    ),
    DetectionRule(
        rule_id="GOV_ID_AADHAAR_LIKE",
        category="Government & National IDs",
        severity="Critical",
        redaction_tag="[REDACTED_AADHAAR]",
        pattern=re.compile(r"\b[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}\b"),
        remediation_tip="Remove 12-digit Aadhaar-like identifiers from public text; use masked VID or last-4 digits only when legally required.",
        priority=84,
    ),
    DetectionRule(
        rule_id="GOV_ID_AADHAAR_LABELED",
        category="Government & National IDs",
        severity="Critical",
        redaction_tag="[REDACTED_AADHAAR]",
        pattern=re.compile(r"(?i)\baadhaar(?:\s*(?:no|number|id|#))?[\s:=]+([2-9]\d{11})\b"),
        remediation_tip="Remove 12-digit Aadhaar-like identifiers from public text; never store or share full UIDAI numbers in profiles.",
        priority=84,
        capture_group=1,
    ),
    DetectionRule(
        rule_id="GOV_ID_PAN_LIKE",
        category="Government & National IDs",
        severity="High",
        redaction_tag="[REDACTED_PAN_ID]",
        pattern=re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
        remediation_tip="Redact PAN-format tax IDs before uploading resumes or portfolio documents publicly.",
        priority=80,
    ),
    DetectionRule(
        rule_id="PII_EMAIL",
        category="Contact PII",
        severity="Medium",
        redaction_tag="[REDACTED_EMAIL]",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        remediation_tip="Replace personal email addresses with a contact form or dedicated public alias to prevent credential stuffing and spam.",
        priority=70,
    ),
    DetectionRule(
        rule_id="PII_PHONE_INTL",
        category="Contact PII",
        severity="High",
        redaction_tag="[REDACTED_PHONE]",
        pattern=re.compile(
            r"(?<!\w)\+\d{1,3}[\s.-]?(?:\d{8,12}|\d{5}[\s.-]\d{5}|(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-]?)\d{3,4}[\s.-]?\d{4})(?!\w)"
        ),
        remediation_tip="Remove direct personal phone numbers from public profiles to protect against SIM-swapping and social engineering.",
        priority=72,
        validator=_valid_phone,
    ),
    DetectionRule(
        rule_id="PII_PHONE_FORMATTED",
        category="Contact PII",
        severity="High",
        redaction_tag="[REDACTED_PHONE]",
        pattern=re.compile(r"(?<!\w)(?:\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}|\d{3}[\s.-]\d{3}[\s.-]\d{4}|\d{5}[\s.-]\d{5})(?!\w)"),
        remediation_tip="Remove direct personal phone numbers from public profiles to reduce phishing, vishing, and doxxing exposure.",
        priority=68,
        validator=_valid_phone,
    ),
    DetectionRule(
        rule_id="PII_PHONE_LABELED",
        category="Contact PII",
        severity="High",
        redaction_tag="[REDACTED_PHONE]",
        pattern=re.compile(r"(?i)\b(?:phone|mobile|tel|cell|whatsapp|contact)\b[\s:=]+(\+?\d[\d\s.-]{8,15}\d)\b"),
        remediation_tip="Remove labeled phone numbers from resumes or JSON profiles before publishing.",
        priority=73,
        capture_group=1,
        validator=_valid_phone,
    ),
    DetectionRule(
        rule_id="NET_IPV4_ADDRESS",
        category="Network & Infrastructure",
        severity="Medium",
        redaction_tag="[REDACTED_IPV4]",
        pattern=re.compile(
            r"(?<![\dv.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])"
        ),
        remediation_tip="Strip internal or host IPv4 addresses from logs, bios, and configs to avoid revealing network topology or jump hosts.",
        priority=60,
        validator=_valid_ipv4,
    ),
    DetectionRule(
        rule_id="SYS_WINDOWS_LOCAL_PATH",
        category="Local Filesystem Paths",
        severity="Medium",
        redaction_tag="[REDACTED_LOCAL_PATH]",
        pattern=re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\(?:[^\s\"'<>|*?\r\n\\]+\\)+[^\s\"'<>|*?\r\n\\,;]+"),
        remediation_tip="Replace workstation Windows paths with relative paths or placeholders so usernames and folder layouts are not disclosed.",
        priority=65,
    ),
    DetectionRule(
        rule_id="SYS_UNIX_LOCAL_PATH",
        category="Local Filesystem Paths",
        severity="Medium",
        redaction_tag="[REDACTED_LOCAL_PATH]",
        pattern=re.compile(r"(?<![A-Za-z0-9._:/-])/(?:Users|home|root|var|etc|opt|srv)/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*"),
        remediation_tip="Replace local Unix/macOS filesystem paths with relative paths or environment variables like `$HOME`.",
        priority=64,
    ),
)

# JSON key names that signal sensitive credential/PII fields when scanning structured profiles.
SENSITIVE_PROFILE_KEY_RULES: tuple[tuple[re.Pattern[str], str, str, str, str, str], ...] = (
    (
        re.compile(r"(?i)(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)"),
        "PROFILE_SENSITIVE_CREDENTIAL_KEY",
        "Credentials & Passwords",
        "Critical",
        "[REDACTED_SECRET_FIELD]",
        "Never include password, token, or secret fields in shareable profile JSON objects; inject credentials only at runtime.",
    ),
    (
        re.compile(r"(?i)^(?:ssn|social_security|aadhaar|uidai|pan|pan_number|tax_id)$"),
        "PROFILE_SENSITIVE_GOV_ID_KEY",
        "Government & National IDs",
        "Critical",
        "[REDACTED_GOV_ID]",
        "Exclude government identification fields from user profile payloads.",
    ),
    (
        re.compile(r"(?i)^(?:phone|mobile|cell|telephone)$"),
        "PROFILE_SENSITIVE_PHONE_KEY",
        "Contact PII",
        "High",
        "[REDACTED_PHONE]",
        "Omit direct phone number fields from public profile exports.",
    ),
)
