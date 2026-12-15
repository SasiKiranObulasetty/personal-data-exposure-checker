"""Pytest configuration with isolated per-test temporary SQLite database."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PROJ_DIR = Path(__file__).resolve().parent.parent
if str(PROJ_DIR) not in sys.path:
    sys.path.insert(0, str(PROJ_DIR))

from backend import db as db_module  # noqa: E402
from backend.app import app  # noqa: E402


@pytest.fixture()
def isolated_db_path(tmp_path: Path) -> Path:
    """Create and configure an isolated SQLite database per test."""
    db_file = tmp_path / "test_privacy_audits.db"
    db_module.configure_database(f"sqlite:///{db_file.as_posix()}")
    db_module.init_db()
    return db_file


@pytest.fixture()
def client(isolated_db_path: Path) -> TestClient:
    """FastAPI TestClient backed by an isolated temporary SQLite database."""
    with TestClient(app) as test_client:
        yield test_client
