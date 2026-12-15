"""Integration, negative, and DB zero-raw-secret persistence tests."""

from __future__ import annotations

from sqlalchemy import select

from backend.db import session_scope
from backend.models import AuditFinding, AuditRecord


def test_health_and_frontend_root_served(client):
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    api_health = client.get("/api/health")
    assert api_health.status_code == 200

    root = client.get("/")
    assert root.status_code == 200
    assert "Personal Data Exposure Checker" in root.text


def test_text_audit_api_and_db_never_stores_raw_secrets(client):
    raw_sk = "sk-test-FAKE00112233445566778899"
    raw_ghp = "ghp_FakeAuditToken112233445566778899"
    raw_email = "leaked.user@example.org"
    raw_password = "UltraSecretPassword!789"
    raw_path = "C:\\Users\\jdoe\\private\\keys.txt"

    payload = {
        "content": (
            f"Contact {raw_email} | path {raw_path}\n"
            f"OPENAI={raw_sk} GITHUB={raw_ghp} password={raw_password}"
        ),
        "source_type": "markdown",
        "label": "Leaky Markdown",
        "save_history": True,
    }
    resp = client.post("/audit/text", json=payload)
    assert resp.status_code == 200
    body = resp.json()

    assert body["stored_in_history"] is True
    assert body["audit_id"] is not None
    assert body["exposure_score"] >= 75
    assert body["severity_tier"] == "Critical"
    assert body["finding_count"] >= 5

    # Verify DB records contain ONLY sanitized/masked data and NEVER raw secrets or PII.
    with session_scope() as db:
        records = db.scalars(select(AuditRecord)).all()
        findings = db.scalars(select(AuditFinding)).all()
        assert len(records) == 1
        assert len(findings) == body["finding_count"]

        serialized_db_text = " ".join(
            [records[0].redacted_preview, records[0].input_label]
            + [f.masked_value for f in findings]
            + [f.remediation_tip for f in findings]
        )
        for sensitive in (raw_sk, raw_ghp, raw_email, raw_password, raw_path):
            assert sensitive not in serialized_db_text


def test_profile_audit_recursively_scans_nested_json_and_keys(client):
    raw_secret = "CustomOpaqueSecretValue99"
    raw_phone = "+91-98765-43210"
    raw_aiza = "AIzaSyFakeProfileKey001122334455667788"

    resp = client.post(
        "/api/audit/profile",
        json={
            "label": "Developer Profile Export",
            "save_history": True,
            "profile": {
                "handle": "amercer-sec",
                "contact": {
                    "phone": raw_phone,
                    "website": "https://example.org",
                },
                "secrets": {
                    "password": raw_secret,
                    "google_api_key": raw_aiza,
                },
            },
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["source_type"] == "profile"
    assert data["finding_count"] == 3
    assert data["severity_tier"] == "Critical"

    redacted_profile = data["redacted_profile"]
    assert redacted_profile["handle"] == "amercer-sec"
    assert redacted_profile["contact"]["website"] == "https://example.org"
    assert redacted_profile["contact"]["phone"] == "[REDACTED_PHONE]"
    assert redacted_profile["secrets"]["password"] == "[REDACTED_SECRET_FIELD]"
    assert redacted_profile["secrets"]["google_api_key"] == "[REDACTED_GOOGLE_API_KEY]"

    for secret in (raw_secret, raw_phone, raw_aiza):
        assert secret not in data["redacted_text"]


def test_audit_history_crud_and_save_history_false(client):
    # save_history=False should not persist
    ephemeral = client.post(
        "/api/audit/text",
        json={"content": "Clean portfolio summary.", "source_type": "bio", "save_history": False},
    )
    assert ephemeral.status_code == 200
    assert ephemeral.json()["stored_in_history"] is False
    assert ephemeral.json()["audit_id"] is None
    assert client.get("/audits").json() == []

    # save_history=True persists and can be listed, inspected, and deleted
    created = client.post(
        "/api/audit/text",
        json={"content": "Reach me at test.person@example.org", "source_type": "bio", "label": "Bio Check"},
    )
    assert created.status_code == 200
    audit_id = created.json()["audit_id"]

    history = client.get("/audits")
    assert history.status_code == 200
    assert len(history.json()) == 1
    assert history.json()[0]["id"] == audit_id
    assert "test.person@example.org" not in history.json()[0]["redacted_preview"]

    detail = client.get(f"/audits/{audit_id}")
    assert detail.status_code == 200
    assert detail.json()["finding_count"] == 1
    assert detail.json()["findings"][0]["masked_value"] == "t***@e***.org"

    deleted = client.delete(f"/audits/{audit_id}")
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "audit_id": audit_id}

    missing = client.get(f"/audits/{audit_id}")
    assert missing.status_code == 404


def test_checklist_and_samples_endpoints(client):
    get_chk = client.get("/checklist", params={"categories": "API Keys & Secrets,Local Filesystem Paths", "severity_tier": "Critical"})
    assert get_chk.status_code == 200
    items = get_chk.json()["items"]
    assert any(item["priority"] == "P0" for item in items)
    assert any(item["category"] == "Local Filesystem Paths" for item in items)

    post_chk = client.post("/api/checklist", json={"categories": [], "severity_tier": "Clean"})
    assert post_chk.status_code == 200
    assert len(post_chk.json()["items"]) >= 2

    samples = client.get("/api/samples")
    assert samples.status_code == 200
    assert len(samples.json()["samples"]) == 3


def test_negative_validation_and_error_codes(client):
    # Blank text -> 422
    blank_resp = client.post("/api/audit/text", json={"content": "    ", "source_type": "text"})
    assert blank_resp.status_code == 422

    # Empty profile -> 422
    empty_profile = client.post("/api/audit/profile", json={"profile": {}})
    assert empty_profile.status_code == 422

    # Non-positive audit_id -> 400
    bad_id = client.get("/api/audits/0")
    assert bad_id.status_code == 400

    bad_del = client.delete("/api/audits/-5")
    assert bad_del.status_code == 400

    # Non-existent audit_id -> 404
    not_found = client.get("/api/audits/99999")
    assert not_found.status_code == 404

    del_not_found = client.delete("/api/audits/99999")
    assert del_not_found.status_code == 404
