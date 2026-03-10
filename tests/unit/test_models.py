"""
Unit Tests — Domain Models
============================
Covers: ForensicEvidence, VideoHash, AuditEntry, ChainOfCustody,
        and all enums (EvidenceCategory, EvidenceStatus, AuditAction, AuditOutcome).

Pytest features used:
  @pytest.mark.parametrize  table-driven enum and field tests
  sample_evidence fixture    from conftest.py
  sample_evidence_factory    factory fixture for multi-record tests
"""

import uuid
from datetime import datetime, timezone

import pytest

from src.models.evidence import (
    AuditAction,
    AuditEntry,
    AuditOutcome,
    ChainOfCustody,
    EvidenceCategory,
    EvidenceStatus,
    ForensicEvidence,
    VideoHash,
)


# ─────────────────────────────────────────────────────────
# ForensicEvidence
# ─────────────────────────────────────────────────────────

class TestForensicEvidence:

    def test_default_generates_uuid(self):
        e = ForensicEvidence()
        uuid.UUID(e.evidence_id)   # raises ValueError if not a valid UUID

    def test_default_incident_id_is_uuid(self):
        e = ForensicEvidence()
        uuid.UUID(e.incident_id)

    def test_default_status_is_active(self):
        e = ForensicEvidence()
        assert e.status == EvidenceStatus.ACTIVE.value

    def test_default_detected_at_is_utc_iso(self):
        e = ForensicEvidence()
        # Should parse without error
        datetime.fromisoformat(e.detected_at.replace("Z", "+00:00"))

    def test_to_dict_contains_all_fields(self, sample_evidence):
        d = sample_evidence.to_dict()
        for field in (
            "evidence_id", "incident_id", "category", "status",
            "model_name", "model_version", "confidence_score",
            "video_clip_path", "metadata", "created_by",
        ):
            assert field in d, f"Missing field: {field}"

    def test_from_dict_roundtrip(self, sample_evidence):
        restored = ForensicEvidence.from_dict(sample_evidence.to_dict())
        assert restored.evidence_id == sample_evidence.evidence_id
        assert restored.category == sample_evidence.category
        assert restored.model_name == sample_evidence.model_name
        assert restored.metadata == sample_evidence.metadata

    def test_from_dict_strips_mongo_id(self, sample_evidence):
        d = {**sample_evidence.to_dict(), "_id": "mongo_internal_id"}
        restored = ForensicEvidence.from_dict(d)
        assert not hasattr(restored, "_id")

    def test_two_defaults_have_different_ids(self):
        e1 = ForensicEvidence()
        e2 = ForensicEvidence()
        assert e1.evidence_id != e2.evidence_id

    @pytest.mark.parametrize("category", [e.value for e in EvidenceCategory])
    def test_all_categories_accepted(self, category):
        e = ForensicEvidence(category=category)
        assert e.category == category

    @pytest.mark.parametrize("status", [e.value for e in EvidenceStatus])
    def test_all_statuses_accepted(self, status):
        e = ForensicEvidence(status=status)
        assert e.status == status

    @pytest.mark.parametrize("score", [0.0, 0.5, 0.99, 1.0])
    def test_confidence_score_range(self, score):
        e = ForensicEvidence(confidence_score=score)
        assert e.confidence_score == score

    def test_metadata_preserved(self, sample_evidence):
        assert sample_evidence.metadata["edge_case"] == "low_light"
        assert sample_evidence.metadata["fps"] == 30

    def test_factory_produces_unique_ids(self, sample_evidence_factory):
        records = [sample_evidence_factory() for _ in range(10)]
        ids = {r.evidence_id for r in records}
        assert len(ids) == 10


# ─────────────────────────────────────────────────────────
# VideoHash
# ─────────────────────────────────────────────────────────

class TestVideoHash:

    @pytest.fixture()
    def vh(self, sample_evidence):
        return VideoHash(
            evidence_id=sample_evidence.evidence_id,
            algorithm="sha3_256",
            hex_digest="a" * 64,
            file_size_bytes=1_048_576,
        )

    def test_default_generates_uuid(self):
        vh = VideoHash()
        uuid.UUID(vh.hash_id)

    def test_to_dict_contains_required_fields(self, vh):
        d = vh.to_dict()
        for f in ("hash_id", "evidence_id", "algorithm", "hex_digest",
                  "file_size_bytes", "computed_at", "is_verified"):
            assert f in d

    def test_from_dict_roundtrip(self, vh):
        restored = VideoHash.from_dict(vh.to_dict())
        assert restored.hash_id == vh.hash_id
        assert restored.hex_digest == vh.hex_digest
        assert restored.algorithm == vh.algorithm
        assert restored.file_size_bytes == vh.file_size_bytes

    def test_from_dict_strips_mongo_id(self, vh):
        d = {**vh.to_dict(), "_id": "mongo_id"}
        restored = VideoHash.from_dict(d)
        assert not hasattr(restored, "_id")

    def test_default_not_verified(self):
        vh = VideoHash()
        assert vh.is_verified is False
        assert vh.verified_at is None

    @pytest.mark.parametrize("algorithm", ["sha3_256", "sha3_512", "sha256"])
    def test_algorithm_stored(self, algorithm):
        vh = VideoHash(algorithm=algorithm)
        assert vh.algorithm == algorithm


# ─────────────────────────────────────────────────────────
# AuditEntry
# ─────────────────────────────────────────────────────────

class TestAuditEntry:

    def test_default_generates_uuid(self):
        entry = AuditEntry()
        uuid.UUID(entry.audit_id)

    def test_to_dict_contains_required_fields(self, sample_audit_entry):
        d = sample_audit_entry.to_dict()
        for f in ("audit_id", "evidence_id", "action", "outcome",
                  "actor", "timestamp", "detail"):
            assert f in d

    def test_timestamp_is_utc_iso(self):
        entry = AuditEntry()
        datetime.fromisoformat(entry.timestamp.replace("Z", "+00:00"))

    @pytest.mark.parametrize("action", [a.value for a in AuditAction])
    def test_all_actions_valid(self, action):
        e = AuditEntry(action=action)
        assert e.action == action

    @pytest.mark.parametrize("outcome", [o.value for o in AuditOutcome])
    def test_all_outcomes_valid(self, outcome):
        e = AuditEntry(outcome=outcome)
        assert e.outcome == outcome

    def test_metadata_defaults_empty_dict(self):
        e = AuditEntry()
        assert e.metadata == {}

    def test_metadata_stored(self):
        meta = {"model_version": "2.0", "size_bytes": 1024}
        e = AuditEntry(metadata=meta)
        assert e.to_dict()["metadata"] == meta


# ─────────────────────────────────────────────────────────
# ChainOfCustody
# ─────────────────────────────────────────────────────────

class TestChainOfCustody:

    def _make_entry(self, evidence_id: str, outcome: str = "SUCCESS") -> AuditEntry:
        return AuditEntry(
            evidence_id=evidence_id,
            action=AuditAction.STORE.value,
            outcome=outcome,
            actor="pytest",
        )

    def test_no_tamper_events_intact(self, sample_evidence):
        entries = [
            self._make_entry(sample_evidence.evidence_id, "SUCCESS"),
            self._make_entry(sample_evidence.evidence_id, "SUCCESS"),
        ]
        chain = ChainOfCustody(evidence=sample_evidence, video_hash=None, audit_trail=entries)
        assert chain.is_integrity_intact() is True

    def test_tamper_event_breaks_integrity(self, sample_evidence):
        entries = [
            self._make_entry(sample_evidence.evidence_id, "SUCCESS"),
            self._make_entry(sample_evidence.evidence_id, "TAMPER_DETECTED"),
        ]
        chain = ChainOfCustody(evidence=sample_evidence, video_hash=None, audit_trail=entries)
        assert chain.is_integrity_intact() is False

    def test_empty_audit_trail_intact(self, sample_evidence):
        chain = ChainOfCustody(evidence=sample_evidence, video_hash=None, audit_trail=[])
        assert chain.is_integrity_intact() is True

    def test_to_dict_structure(self, sample_evidence, sample_video_hash):
        entries = [self._make_entry(sample_evidence.evidence_id)]
        chain = ChainOfCustody(
            evidence=sample_evidence,
            video_hash=sample_video_hash,
            audit_trail=entries,
        )
        d = chain.to_dict()
        assert "evidence" in d
        assert "video_hash" in d
        assert "audit_trail" in d
        assert "integrity_intact" in d
        assert d["total_audit_entries"] == 1

    def test_to_dict_no_video_hash(self, sample_evidence):
        chain = ChainOfCustody(evidence=sample_evidence, video_hash=None, audit_trail=[])
        assert chain.to_dict()["video_hash"] is None

    @pytest.mark.parametrize("n_entries", [0, 1, 5, 100])
    def test_audit_trail_count(self, sample_evidence, n_entries):
        entries = [self._make_entry(sample_evidence.evidence_id) for _ in range(n_entries)]
        chain = ChainOfCustody(evidence=sample_evidence, video_hash=None, audit_trail=entries)
        assert chain.to_dict()["total_audit_entries"] == n_entries
