"""Unit and edge-case tests for the Privacy Audit Engine."""

from __future__ import annotations

from backend.models import TextAuditRequest
from backend.services.audit_service import run_text_audit
from backend.services.sanitizer import mask_sensitive_value
from backend.services.scoring import compute_exposure_score


def test_detects_api_keys_and_private_key_headers(isolated_db_path):
    from backend.db import session_scope

    raw_sk = "sk-proj-SYNTHETIC998877665544332211"
    raw_ghp = "ghp_SyntheticTokenValue1234567890abcdef"
    raw_aiza = "AIzaSyDummyExampleKey000000000000000000"
    raw_akia = "AKIAIOSFODNN7EXAMPLE"

    content = (
        f"Keys: {raw_sk} | {raw_ghp} | {raw_aiza} | {raw_akia}\n"
        "-----BEGIN RSA PRIVATE KEY-----"
    )
    with session_scope() as db:
        result = run_text_audit(
            TextAuditRequest(content=content, source_type="text", label="Key Scan", save_history=False),
            db,
        )

    rule_ids = {f.rule_id for f in result.findings}
    assert "SECRET_OPENAI_STRIPE_SK" in rule_ids
    assert "SECRET_GITHUB_TOKEN" in rule_ids
    assert "SECRET_GOOGLE_AIZA_KEY" in rule_ids
    assert "SECRET_AWS_ACCESS_KEY" in rule_ids
    assert "SECRET_PRIVATE_KEY_HEADER" in rule_ids
    assert result.exposure_score >= 75
    assert result.severity_tier == "Critical"

    for secret in (raw_sk, raw_ghp, raw_aiza, raw_akia):
        assert secret not in result.redacted_text
        assert all(secret not in f.masked_value for f in result.findings)


def test_detects_pii_gov_ids_paths_ips_and_passwords(isolated_db_path):
    from backend.db import session_scope

    content = (
        "Email: jdoe.demo@example.org\n"
        "Phone: +1-415-555-0194\n"
        "SSN: 123-45-6789\n"
        "Aadhaar: 2345 6789 0123\n"
        "PAN: ABCDE1234F\n"
        "Host: 192.168.14.22\n"
        "WinPath: C:\\Users\\jdoe\\Documents\\resume_secret.pdf\n"
        "UnixPath: /home/jdoe/.ssh/id_rsa\n"
        'password="DemoSecretValue!99"\n'
    )
    with session_scope() as db:
        result = run_text_audit(
            TextAuditRequest(content=content, source_type="resume", label="Full PII Scan", save_history=False),
            db,
        )

    rule_ids = {f.rule_id for f in result.findings}
    assert "PII_EMAIL" in rule_ids
    assert bool({"PII_PHONE_INTL", "PII_PHONE_LABELED"} & rule_ids)
    assert "GOV_ID_SSN_LIKE" in rule_ids
    assert "GOV_ID_AADHAAR_LIKE" in rule_ids
    assert "GOV_ID_PAN_LIKE" in rule_ids
    assert "NET_IPV4_ADDRESS" in rule_ids
    assert "SYS_WINDOWS_LOCAL_PATH" in rule_ids
    assert "SYS_UNIX_LOCAL_PATH" in rule_ids
    assert "SECRET_PASSWORD_ASSIGNMENT" in rule_ids

    sensitive_literals = [
        "jdoe.demo@example.org",
        "+1-415-555-0194",
        "123-45-6789",
        "2345 6789 0123",
        "ABCDE1234F",
        "192.168.14.22",
        "C:\\Users\\jdoe\\Documents\\resume_secret.pdf",
        "/home/jdoe/.ssh/id_rsa",
        "DemoSecretValue!99",
    ]
    for item in sensitive_literals:
        assert item not in result.redacted_text


def test_clean_input_scores_zero_risk(isolated_db_path):
    from backend.db import session_scope

    clean_bio = (
        "Alex Mercer is a security researcher focused on static analysis, "
        "threat modeling, and scikit-learn pipelines (release v1.2.3.4). "
        "Read our sk-networking-guide on example.org."
    )
    with session_scope() as db:
        result = run_text_audit(
            TextAuditRequest(content=clean_bio, source_type="bio", label="Clean Bio", save_history=False),
            db,
        )

    assert result.exposure_score == 0
    assert result.severity_tier == "Clean"
    assert result.finding_count == 0
    assert result.findings == []
    assert result.redacted_text == clean_bio
    assert len(result.checklist) >= 1


def test_overlapping_secret_inside_password_assignment_resolves_cleanly(isolated_db_path):
    from backend.db import session_scope

    raw_key = "sk-proj-SYNTHETIC998877665544332211"
    content = f"api_secret={raw_key}"
    with session_scope() as db:
        result = run_text_audit(
            TextAuditRequest(content=content, source_type="text", label="Overlap Test", save_history=False),
            db,
        )

    assert result.finding_count == 1
    assert result.findings[0].rule_id == "SECRET_OPENAI_STRIPE_SK"
    assert raw_key not in result.redacted_text
    assert result.redacted_text == "api_secret=[REDACTED_API_KEY]"


def test_masking_and_scoring_edge_cases():
    assert mask_sensitive_value("alex.mercer@example.org", "Contact PII") == "a***@e***.org"
    assert mask_sensitive_value("Short1", "Credentials & Passwords") == "********"
    assert mask_sensitive_value("VeryLongSecret123", "Credentials & Passwords") == "V*******"
    assert mask_sensitive_value("C:\\Users\\jdoe\\file.txt", "Local Filesystem Paths").startswith("C:\\****\\")

    assert compute_exposure_score([]) == (0, "Clean")
    score, tier = compute_exposure_score(["Critical"])
    assert score == 40
    assert tier == "High"  # Critical finding elevates tier to at least High
