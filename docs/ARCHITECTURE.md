# Architecture — Personal Data Exposure Checker

## 1. Design Principles & Threat Model
- **Local-First Inspection:** All scanning occurs strictly against user-submitted payloads (`text`, `markdown`, `bio`, `resume`, or `profile` JSON). The application performs zero external scraping, outbound crawling, or telemetry calls.
- **Zero-Raw-Secret Persistence:** SQLite persists *only* one-way `SHA-256` input digests, score metadata, redacted previews, and irreversibly masked finding previews (`AuditRecord` and `AuditFinding`). Raw secret values, raw PII, and unredacted input text are discarded immediately after the request completes.
- **Overlap-Safe Redaction:** `resolve_overlapping_spans` orders detections by rule priority and span length so higher-severity matches (e.g., API keys inside password assignments) take precedence without corrupting character offsets during redaction.

## 2. Component Architecture

```mermaid
flowchart LR
    UI["Frontend SPA (HTML/CSS/JS)"] -->|"POST /api/audit/text"| API["FastAPI App (backend/app.py)"]
    UI -->|"POST /api/audit/profile"| API
    UI -->|"GET/DELETE /api/audits"| API
    UI -->|"GET /api/checklist"| API

    API -->|"Validate & Route"| SVC["Audit Service (audit_service.py)"]
    SVC -->|"Pattern & Key Rules"| PAT["Pattern Catalog (patterns.py)"]
    SVC -->|"Mask & Redact"| SAN["Sanitizer (sanitizer.py)"]
    SVC -->|"Score & Tier"| SCR["Scoring Engine (scoring.py)"]
    SVC -->|"Action Items"| CHK["Checklist Builder (checklist.py)"]
    SVC -->|"Masked Records Only"| DB[("SQLite via SQLAlchemy 2.x")]
```

## 3. Data Flow
1. **Input Validation:** Pydantic schemas (`TextAuditRequest`, `ProfileAuditRequest`) enforce non-empty, bounded payloads (`<= 100,000` chars for text).
2. **Detection:**
   - Text inputs pass directly through `DETECTION_RULES` covering API keys (`sk-`, `ghp_`, `AIza`, `AKIA`, PEM private keys), password/secret assignments, SSN/Aadhaar/PAN patterns, email, phone, IPv4, and Windows/Unix local paths.
   - Profile JSON inputs are recursively flattened by JSON path (`contact.email`, `env_backup.password`, etc.) and evaluated with both regex rules and `SENSITIVE_PROFILE_KEY_RULES` context heuristics.
3. **Sanitization & Scoring:** Matched spans are masked (`mask_sensitive_value`), redacted in place (`apply_redactions`), and weighted into a `0–100` Privacy Exposure Score (`Clean`, `Low`, `Medium`, `High`, `Critical`).
4. **Storage:** When `save_history=True`, `AuditRecord` and `AuditFinding` rows store only `input_sha256`, `redacted_preview`, and `masked_value`.
5. **Remediation:** `build_remediation_checklist` emits deduplicated `P0`–`P3` hardening steps mapped to the detected exposure categories.
