# Personal Data Exposure Checker

A local-first **Cybersecurity & Privacy Audit Engine** built with **FastAPI**, **SQLite (SQLAlchemy 2.x)**, and a responsive **HTML/CSS/JavaScript** console that inspects user-submitted bios, resumes, markdown snippets, and structured profile JSON for unintentionally leaked PII, credentials, and local filesystem paths—without ever storing raw secrets.

---

## Overview & Problem

Developers, job seekers, and open-source contributors frequently paste resumes, portfolio bios, configuration snippets, or profile JSON exports onto public websites and repositories. In doing so, they often leak:
- Hardcoded API keys (`sk-`, `ghp_`, `AIza`, `AKIA`) and private key headers
- Inline `password=` / `secret=` assignments or sensitive JSON credential fields
- Personal emails, phone numbers, and government ID patterns (SSN-like, Aadhaar-like, PAN-like)
- Internal IPv4 addresses and local workstation paths (`C:\Users\<user>\...`, `/home/<user>/...`)

**Personal Data Exposure Checker** scans strictly user-submitted local inputs (zero external scraping) to detect exposures, calculate a quantitative **Privacy Exposure Score (0–100)** and **Severity Tier**, produce a **highlighted redacted preview**, and generate a **prioritized remediation checklist**.

---

## Motivation & Objectives

1. **Zero-Raw-Secret Persistence:** Audit history must never become a secondary secret leak. SQLite stores only one-way `SHA-256` input digests, redacted excerpts, and irreversibly masked finding previews.
2. **Pre-Publish Hygiene:** Provide an interactive local workflow for developers and security analysts to sanitize bios, resumes, and JSON exports before publishing.
3. **Actionable Remediation:** Pair every detection with concrete `P0`–`P3` remediation steps rather than generic warnings.

---

## Key Features

- **Dual-Mode Privacy Audit Engine:**
  - **Text / Bio / Markdown Scanner (`/api/audit/text` & `/audit/text`):** Regex + heuristic validation across API keys, PEM headers, password assignments, SSN/Aadhaar/PAN IDs, emails, international/formatted phone numbers, IPv4 addresses, and Windows/Unix local paths.
  - **Recursive Profile JSON Scanner (`/api/audit/profile` & `/audit/profile`):** Traverses nested dictionaries and lists with JSON dot-path tracking (`contact.phone`, `secrets.password`) and key-context detection for sensitive fields.
- **Overlap-Safe Redaction & Irreversible Masking:** Resolves overlapping spans by rule priority and span length, replacing leaked tokens with `[REDACTED_*]` tags and masking previews (e.g., `a***@e***.org`, `V*******`).
- **Exposure Scoring & Severity Tiers:** Scores inputs `0–100` (`Clean`, `Low`, `Medium`, `High`, `Critical`); clean inputs with zero exposures score `0` (`Clean`).
- **Tailored Remediation Checklist (`/api/checklist` & `/checklist`):** Emits deduplicated `P0`–`P3` hardening actions tailored to detected categories.
- **Interactive Web Console (`/`):** Side-by-side input scanner, synthetic sample loader, highlighted redacted viewer with one-click copy, findings table, interactive checklist, and sanitized history inspector/deletion.

---

## Tech Stack

- **Backend:** Python, FastAPI, Pydantic v2, SQLAlchemy 2.x, SQLite, Uvicorn
- **Frontend:** Vanilla HTML5, CSS3, ES2022 JavaScript (served directly by FastAPI)
- **Testing:** Pytest, FastAPI `TestClient` (`httpx`), isolated per-test temporary SQLite databases
- **Packaging / Deploy:** Docker, Docker Compose, Render (`render.yaml`)

---

## Architecture

```mermaid
flowchart LR
    UI["Frontend Console (HTML/CSS/JS)"] -->|"POST /api/audit/text"| API["FastAPI App (backend/app.py)"]
    UI -->|"POST /api/audit/profile"| API
    UI -->|"GET/DELETE /api/audits"| API
    UI -->|"GET /api/checklist"| API

    API -->|"Validate & Route"| SVC["Audit Service (audit_service.py)"]
    SVC -->|"Regex & Key Rules"| PAT["Pattern Catalog (patterns.py)"]
    SVC -->|"Mask & Redact"| SAN["Sanitizer (sanitizer.py)"]
    SVC -->|"0-100 Risk Score"| SCR["Scoring Engine (scoring.py)"]
    SVC -->|"P0-P3 Actions"| CHK["Checklist Builder (checklist.py)"]
    SVC -->|"Sanitized Records Only"| DB[("SQLite via SQLAlchemy 2.x")]
```

For deeper design details and threat-model invariants, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Directory Structure

```text
Personal_Data_Exposure_Checker/
├── backend/
│   ├── __init__.py
│   ├── app.py                  # FastAPI app, API routes, static SPA mount, lifespan
│   ├── db.py                   # SQLAlchemy 2.x engine, session management, SQLite pragmas
│   ├── models.py               # ORM models (AuditRecord, AuditFinding) & Pydantic schemas
│   └── services/
│       ├── __init__.py
│       ├── audit_service.py    # Text & recursive profile audit orchestration + history CRUD
│       ├── checklist.py        # Prioritized P0-P3 remediation checklist generator
│       ├── patterns.py         # Curated PII, credential, ID, IP, and path detection rules
│       ├── sanitizer.py        # Masking, SHA-256 hashing, overlap resolution, redaction
│       └── scoring.py          # Weighted 0-100 exposure score & severity tier mapping
├── data/
│   └── samples.json            # Synthetic zero-PII demo samples (leaky & clean presets)
├── deploy/
│   ├── .env.example
│   ├── Dockerfile
│   ├── docker-compose.yml
│   └── render.yaml
├── docs/
│   └── ARCHITECTURE.md
├── frontend/
│   ├── app.js
│   ├── index.html
│   └── styles.css
├── tests/
│   ├── __init__.py
│   ├── conftest.py             # Isolated tmp_path SQLite DB + TestClient fixture
│   ├── test_api_and_privacy.py # API CRUD, validation, and DB zero-raw-secret checks
│   └── test_audit_engine.py    # Unit & edge-case tests for detectors, masking, scoring
├── .gitignore
├── README.md
└── requirements.txt
```

---

## Prerequisites & Setup

1. **Python 3.11+** (verified locally with Python 3.14 inside a virtual environment)
2. Install dependencies from the project root:

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

---

## Environment Variables

Optional configuration (see `deploy/.env.example`):

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./data/privacy_audits.db` | SQLAlchemy database connection string |
| `HOST` | `127.0.0.1` | Server bind host (when passed to Uvicorn) |
| `PORT` | `8000` | Server bind port (when passed to Uvicorn) |

---

## Verified Run & Test Commands

### Run the Application Locally

From the `Personal_Data_Exposure_Checker` directory:

```bash
uvicorn backend.app:app --reload --host 127.0.0.1 --port 8000
```

Then open:
- Web Console: `http://127.0.0.1:8000/`
- Interactive API Docs (Swagger UI): `http://127.0.0.1:8000/docs`
- Health Check: `http://127.0.0.1:8000/health`

### Run the Test Suite

Verified test command run from the project root:

```bash
python -m pytest tests -v
```

**Observed Verification Result:**
- **11 passed, 0 failed** across `tests/test_api_and_privacy.py` and `tests/test_audit_engine.py`, verifying:
  - Detection of `sk-`, `ghp_`, `AIza`, `AKIA`, PEM private key headers, password fields, SSN/Aadhaar/PAN patterns, emails, phone numbers, IPv4 addresses, and Windows/Unix local paths
  - Clean inputs scoring `0` (`Clean`) and avoiding false positives on hyphenated slugs (`sk-networking-guide`) and version strings (`v1.2.3.4`)
  - Recursive JSON profile scanning and sensitive key heuristics
  - Direct SQLite table inspection confirming **raw secret values and raw PII are never stored unredacted**
  - Full `/audit/text`, `/audit/profile`, `/audits`, `/checklist`, `/samples`, `/health`, and negative error-handling (`400`, `404`, `422`) coverage

---

## Deployment

Deployment manifests are provided in `deploy/`:
- `deploy/Dockerfile` and `deploy/docker-compose.yml` for containerized deployment with persistent SQLite volume mounting (`/app/data`)
- `deploy/render.yaml` for Render web service deployment

*Note: `deploy/Dockerfile` and `deploy/docker-compose.yml` are ready for container environments; because Docker daemon is not installed on the local Windows host, container image builds were not executed locally.*

---

## Limitations

- **Pattern-Based Detection:** Detection relies on curated regular expressions, structural validators, and JSON key heuristics rather than an entropy-based ML classifier; arbitrary high-entropy secrets lacking known prefixes or sensitive key names may not be flagged.
- **Single-User Local History:** Audit history does not implement multi-tenant authentication or user accounts, as the tool is designed as a local-first pre-publish privacy checker.
- **No External Scraping:** By design, the engine inspects only user-submitted text and JSON payloads and does not crawl external URLs or GitHub repositories.
