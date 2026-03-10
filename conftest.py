"""
conftest.py — Root pytest configuration for Forensic Secure Storage
=====================================================================
Auto-discovered by pytest. Provides:

  - PYTHONPATH fixup   → `src.*` importable without `pip install -e .`
  - Shared fixtures    → available to ALL test modules automatically
  - Marker registration
  - Auto-mark by directory (unit/ → mark.unit, integration/ → mark.integration)

Scope guide:
  session  → created once per `pytest` invocation (expensive objects)
  module   → created once per test file
  function → created fresh per test (default — safest)
"""

import os
import secrets
import sys
import uuid
from pathlib import Path
from typing import Dict

import pytest

# ── PYTHONPATH fix so `from src.xyz import ...` works ─────────────────────
_ROOT = Path(__file__).parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


# ─────────────────────────────────────────────────────────────────────────
# Hooks
# ─────────────────────────────────────────────────────────────────────────

def pytest_configure(config: pytest.Config) -> None:
    """Register custom markers — prevents PytestUnknownMarkWarning."""
    for marker_line in [
        "unit: Fast, no external service dependencies",
        "integration: Requires all components wired together",
        "crypto: Cryptographic correctness tests",
        "database: Storage adapter tests",
        "slow: Takes more than 5 seconds",
        "smoke: Minimal sanity check",
        "security: Tamper detection and auth failure tests",
    ]:
        config.addinivalue_line("markers", marker_line)


def pytest_collection_modifyitems(config: pytest.Config, items: list) -> None:
    """
    Auto-apply markers based on test file location.
    Tests in tests/unit/        → @pytest.mark.unit
    Tests in tests/integration/ → @pytest.mark.integration
    """
    for item in items:
        path = str(item.fspath)
        existing = {m.name for m in item.iter_markers()}
        if "/unit/" in path and "unit" not in existing:
            item.add_marker(pytest.mark.unit)
        elif "/integration/" in path and "integration" not in existing:
            item.add_marker(pytest.mark.integration)


# ─────────────────────────────────────────────────────────────────────────
# Session-scoped fixtures  (created once — fast, immutable objects only)
# ─────────────────────────────────────────────────────────────────────────

@pytest.fixture(scope="session")
def master_key() -> bytes:
    """
    Fixed 32-byte AES-256 master key for the whole test session.
    Using a fixed key (not random) makes test failures reproducible.
    """
    return bytes(range(32))  # 0x00..0x1f — deterministic


@pytest.fixture(scope="session")
def crypto_engine(master_key):
    """
    A CryptoEngine built from the session master key.
    Shared across all tests — read-only, thread-safe.
    """
    from src.crypto.engine import CryptoEngine
    return CryptoEngine(master_key=master_key)


@pytest.fixture(scope="session")
def project_root() -> Path:
    return _ROOT


# ─────────────────────────────────────────────────────────────────────────
# Function-scoped fixtures  (fresh per test — mutable objects)
# ─────────────────────────────────────────────────────────────────────────

@pytest.fixture()
def fresh_crypto(master_key):
    """
    A fresh CryptoEngine per test — use when the test mutates engine state
    or needs total isolation. Slightly slower than the session fixture.
    """
    from src.crypto.engine import CryptoEngine
    return CryptoEngine(master_key=master_key)


@pytest.fixture()
def random_key() -> bytes:
    """A fresh random 32-byte key for each test."""
    return secrets.token_bytes(32)


@pytest.fixture()
def sample_evidence():
    """A ForensicEvidence with realistic test data."""
    from src.models.evidence import EvidenceCategory, ForensicEvidence
    return ForensicEvidence(
        evidence_id=str(uuid.uuid4()),
        incident_id=str(uuid.uuid4()),
        category=EvidenceCategory.ACCIDENT.value,
        model_name="SafetyNet",
        model_version="1.0.0",
        confidence_score=0.97,
        video_clip_path="/evidence/clips/clip_001.mp4",
        metadata={"edge_case": "low_light", "fps": 30, "camera": "CAM-01"},
        created_by="pytest",
    )


@pytest.fixture()
def sample_evidence_factory():
    """
    Factory fixture — call it to produce multiple evidence records
    with different IDs in a single test.

    Usage:
        def test_something(sample_evidence_factory):
            e1 = sample_evidence_factory(category="accident")
            e2 = sample_evidence_factory(category="near_miss")
    """
    from src.models.evidence import ForensicEvidence

    def _make(**kwargs) -> ForensicEvidence:
        defaults = dict(
            evidence_id=str(uuid.uuid4()),
            incident_id=str(uuid.uuid4()),
            category="accident",
            model_name="SafetyNet",
            model_version="1.0.0",
            confidence_score=0.90,
            video_clip_path="/evidence/clips/clip.mp4",
            metadata={},
            created_by="pytest_factory",
        )
        defaults.update(kwargs)
        return ForensicEvidence(**defaults)

    return _make


@pytest.fixture()
def sample_video_hash(sample_evidence):
    """A VideoHash linked to sample_evidence."""
    from src.models.evidence import VideoHash
    return VideoHash(
        evidence_id=sample_evidence.evidence_id,
        algorithm="sha3_256",
        hex_digest="a" * 64,
        file_size_bytes=2_048_000,
    )


@pytest.fixture()
def sample_audit_entry(sample_evidence):
    """An AuditEntry for a STORE operation on sample_evidence."""
    from src.models.evidence import AuditAction, AuditEntry, AuditOutcome
    return AuditEntry(
        evidence_id=sample_evidence.evidence_id,
        action=AuditAction.STORE.value,
        outcome=AuditOutcome.SUCCESS.value,
        actor="pytest",
        detail="Test store operation",
    )


@pytest.fixture()
def fake_video_bytes() -> bytes:
    """Small deterministic bytes simulating a video clip."""
    return b"FAKE_VIDEO_STREAM_" * 512   # ~9 KB


@pytest.fixture()
def mongo_adapter():
    """An in-memory MongoAdapter (no real MongoDB required)."""
    from src.storage.mongo_store import MongoAdapter
    return MongoAdapter(mongo_config=None)


@pytest.fixture()
def sqlite_db():
    """An in-memory SQLite DatabaseAdapter."""
    from src.storage.postgres_store import DatabaseAdapter
    return DatabaseAdapter(pg_config=None, sqlite_path=":memory:")


@pytest.fixture()
def audit_repo(sqlite_db):
    """An AuditLogRepository backed by in-memory SQLite."""
    from src.storage.postgres_store import AuditLogRepository
    return AuditLogRepository(sqlite_db)


@pytest.fixture()
def evidence_repo(mongo_adapter, crypto_engine):
    """An EvidenceRepository backed by in-memory mock."""
    from src.storage.mongo_store import EvidenceRepository
    return EvidenceRepository(mongo_adapter, crypto_engine)


@pytest.fixture()
def video_hash_repo(mongo_adapter):
    """A VideoHashRepository backed by in-memory mock."""
    from src.storage.mongo_store import VideoHashRepository
    return VideoHashRepository(mongo_adapter)


@pytest.fixture()
def storage_engine(crypto_engine, evidence_repo, video_hash_repo, audit_repo):
    """
    A fully-wired StorageEngine using all in-memory backends.
    No external services required.
    """
    from src.storage.engine import StorageEngine
    return StorageEngine(crypto_engine, evidence_repo, video_hash_repo, audit_repo)
