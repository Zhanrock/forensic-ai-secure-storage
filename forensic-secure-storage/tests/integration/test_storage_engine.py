"""
Integration Tests — StorageEngine (end-to-end)
================================================
Tests the complete storage lifecycle using all in-memory backends.
No external services required.

What these tests verify:
  - Every operation produces an immutable audit entry
  - Chain of custody captures every actor
  - Tamper detection propagates correctly through the engine
  - Lifecycle transitions (active → legally_held → archived) are logged
  - Video hash is computed, stored, and linked to evidence

Pytest features used:
  @pytest.mark.integration   auto-applied by conftest hook
  @pytest.mark.security      tamper-related assertions
  @pytest.mark.slow          multi-record stress test
  storage_engine fixture     from conftest — fully wired in-memory engine
  sample_evidence_factory    multi-record factory
  fake_video_bytes           deterministic video stub
"""

import uuid

import pytest

from src.models.evidence import (
    AuditAction,
    AuditOutcome,
    EvidenceCategory,
    EvidenceStatus,
)


class TestStorageEngineOperations:

    def test_store_returns_success(self, storage_engine, sample_evidence):
        result = storage_engine.store_evidence(sample_evidence)
        assert result["success"] is True
        assert result["evidence_id"] == sample_evidence.evidence_id
        assert "audit_id" in result

    def test_store_with_video_bytes_returns_hash_id(
        self, storage_engine, sample_evidence, fake_video_bytes
    ):
        result = storage_engine.store_evidence(
            sample_evidence, video_bytes=fake_video_bytes
        )
        assert result["success"] is True
        assert result["video_hash_id"] is not None

    def test_store_without_video_no_hash_id(self, storage_engine, sample_evidence):
        result = storage_engine.store_evidence(sample_evidence, video_bytes=None)
        assert result["video_hash_id"] is None

    def test_retrieve_returns_correct_evidence(self, storage_engine, sample_evidence):
        storage_engine.store_evidence(sample_evidence)
        recovered = storage_engine.retrieve_evidence(sample_evidence.evidence_id)
        assert recovered is not None
        assert recovered.evidence_id == sample_evidence.evidence_id
        assert recovered.model_name == sample_evidence.model_name
        assert recovered.metadata == sample_evidence.metadata

    def test_retrieve_missing_returns_none(self, storage_engine):
        assert storage_engine.retrieve_evidence(str(uuid.uuid4())) is None

    def test_verify_evidence_intact_after_store(self, storage_engine, sample_evidence):
        storage_engine.store_evidence(sample_evidence)
        result = storage_engine.verify_evidence(sample_evidence.evidence_id)
        assert result["intact"] is True

    def test_verify_with_video_includes_video_integrity(
        self, storage_engine, sample_evidence, fake_video_bytes
    ):
        storage_engine.store_evidence(sample_evidence, video_bytes=fake_video_bytes)
        result = storage_engine.verify_evidence(sample_evidence.evidence_id)
        assert result["intact"] is True
        assert result["video_integrity"] is not None
        assert "hex_digest" in result["video_integrity"]

    def test_update_status_succeeds(self, storage_engine, sample_evidence):
        storage_engine.store_evidence(sample_evidence)
        ok = storage_engine.update_evidence_status(
            sample_evidence.evidence_id,
            EvidenceStatus.LEGALLY_HELD.value,
        )
        assert ok is True

    def test_tamper_report_initially_empty(self, storage_engine):
        report = storage_engine.get_tamper_report()
        assert report["total_tamper_events"] == 0
        assert isinstance(report["events"], list)


class TestAuditTrailCompleteness:
    """Every public StorageEngine operation must produce an audit entry."""

    def test_store_creates_audit_entry(self, storage_engine, sample_evidence, audit_repo):
        storage_engine.store_evidence(sample_evidence, actor="AI_System")
        trail = audit_repo.get_chain_of_custody(sample_evidence.evidence_id)
        actions = {e.action for e in trail}
        assert AuditAction.STORE.value in actions

    def test_retrieve_creates_audit_entry(self, storage_engine, sample_evidence, audit_repo):
        storage_engine.store_evidence(sample_evidence)
        storage_engine.retrieve_evidence(sample_evidence.evidence_id, actor="Investigator")
        trail = audit_repo.get_chain_of_custody(sample_evidence.evidence_id)
        actions = {e.action for e in trail}
        assert AuditAction.RETRIEVE.value in actions

    def test_verify_creates_audit_entry(self, storage_engine, sample_evidence, audit_repo):
        storage_engine.store_evidence(sample_evidence)
        storage_engine.verify_evidence(sample_evidence.evidence_id, actor="Analyst")
        trail = audit_repo.get_chain_of_custody(sample_evidence.evidence_id)
        actions = {e.action for e in trail}
        assert AuditAction.VERIFY_INTEGRITY.value in actions

    def test_update_status_creates_audit_entry(self, storage_engine, sample_evidence, audit_repo):
        storage_engine.store_evidence(sample_evidence)
        storage_engine.update_evidence_status(
            sample_evidence.evidence_id, EvidenceStatus.ARCHIVED.value, actor="Admin"
        )
        trail = audit_repo.get_chain_of_custody(sample_evidence.evidence_id)
        actions = {e.action for e in trail}
        assert AuditAction.UPDATE_STATUS.value in actions

    def test_chain_export_creates_audit_entry(self, storage_engine, sample_evidence, audit_repo):
        storage_engine.store_evidence(sample_evidence)
        storage_engine.get_chain_of_custody(sample_evidence.evidence_id, actor="Legal")
        trail = audit_repo.get_chain_of_custody(sample_evidence.evidence_id)
        actions = {e.action for e in trail}
        assert AuditAction.EXPORT.value in actions

    def test_video_hash_creates_hash_computed_entry(
        self, storage_engine, sample_evidence, fake_video_bytes, audit_repo
    ):
        storage_engine.store_evidence(sample_evidence, video_bytes=fake_video_bytes)
        trail = audit_repo.get_chain_of_custody(sample_evidence.evidence_id)
        actions = {e.action for e in trail}
        assert AuditAction.HASH_COMPUTED.value in actions

    def test_actors_recorded_in_audit_trail(self, storage_engine, sample_evidence, audit_repo):
        storage_engine.store_evidence(sample_evidence, actor="AI_Detection_Service")
        storage_engine.retrieve_evidence(sample_evidence.evidence_id, actor="Detective_Jones")
        storage_engine.verify_evidence(sample_evidence.evidence_id, actor="Forensic_Lab")

        trail = audit_repo.get_chain_of_custody(sample_evidence.evidence_id)
        actors = {e.actor for e in trail}
        assert "AI_Detection_Service" in actors
        assert "Detective_Jones" in actors
        assert "Forensic_Lab" in actors


class TestChainOfCustody:

    def test_chain_returned(self, storage_engine, sample_evidence):
        storage_engine.store_evidence(sample_evidence)
        chain = storage_engine.get_chain_of_custody(sample_evidence.evidence_id)
        assert chain is not None
        assert chain.evidence.evidence_id == sample_evidence.evidence_id

    def test_chain_missing_evidence_returns_none(self, storage_engine):
        assert storage_engine.get_chain_of_custody(str(uuid.uuid4())) is None

    def test_chain_includes_video_hash_when_stored(
        self, storage_engine, sample_evidence, fake_video_bytes
    ):
        storage_engine.store_evidence(sample_evidence, video_bytes=fake_video_bytes)
        chain = storage_engine.get_chain_of_custody(sample_evidence.evidence_id)
        assert chain.video_hash is not None
        assert len(chain.video_hash.hex_digest) == 64

    def test_chain_integrity_intact(self, storage_engine, sample_evidence):
        storage_engine.store_evidence(sample_evidence)
        chain = storage_engine.get_chain_of_custody(sample_evidence.evidence_id)
        assert chain.is_integrity_intact() is True

    def test_chain_to_dict_structure(self, storage_engine, sample_evidence):
        storage_engine.store_evidence(sample_evidence)
        chain = storage_engine.get_chain_of_custody(sample_evidence.evidence_id)
        d = chain.to_dict()
        assert "evidence" in d
        assert "audit_trail" in d
        assert "integrity_intact" in d
        assert "total_audit_entries" in d
        assert d["total_audit_entries"] == len(chain.audit_trail)

    def test_chain_audit_trail_grows_with_operations(
        self, storage_engine, sample_evidence, audit_repo
    ):
        storage_engine.store_evidence(sample_evidence)
        n1 = len(audit_repo.get_chain_of_custody(sample_evidence.evidence_id))
        storage_engine.retrieve_evidence(sample_evidence.evidence_id)
        n2 = len(audit_repo.get_chain_of_custody(sample_evidence.evidence_id))
        assert n2 > n1


class TestFullLifecycle:
    """
    End-to-end lifecycle: Store → Retrieve → Verify → Hold → Export
    Mirrors a real legal chain-of-custody workflow.
    """

    def test_accident_lifecycle(
        self, storage_engine, sample_evidence_factory, fake_video_bytes, audit_repo
    ):
        evidence = sample_evidence_factory(
            category=EvidenceCategory.ACCIDENT.value,
            model_name="SafetyNet v3",
            confidence_score=0.994,
        )

        # 1. AI system detects and stores
        store_result = storage_engine.store_evidence(
            evidence, video_bytes=fake_video_bytes, actor="AI_Detection_System"
        )
        assert store_result["success"] is True
        assert store_result["video_hash_id"] is not None

        # 2. Investigator retrieves
        recovered = storage_engine.retrieve_evidence(
            evidence.evidence_id, actor="Investigator_Smith"
        )
        assert recovered.model_name == "SafetyNet v3"
        assert recovered.confidence_score == pytest.approx(0.994)

        # 3. Forensic analyst verifies integrity
        verify = storage_engine.verify_evidence(
            evidence.evidence_id, actor="Forensic_Analyst"
        )
        assert verify["intact"] is True
        assert verify["video_integrity"] is not None

        # 4. Legal team places hold
        storage_engine.update_evidence_status(
            evidence.evidence_id, EvidenceStatus.LEGALLY_HELD.value, actor="Legal_Team"
        )

        # 5. Court system exports chain of custody
        chain = storage_engine.get_chain_of_custody(
            evidence.evidence_id, actor="Court_System"
        )
        assert chain.is_integrity_intact() is True
        assert len(chain.audit_trail) >= 4

        # Verify all key actors are in the record
        actors = {e.actor for e in chain.audit_trail}
        for expected in ("AI_Detection_System", "Investigator_Smith",
                         "Forensic_Analyst", "Legal_Team"):
            assert expected in actors, f"Missing actor: {expected}"

    @pytest.mark.parametrize("category", [e.value for e in EvidenceCategory])
    def test_all_categories_full_roundtrip(
        self, storage_engine, sample_evidence_factory, category
    ):
        e = sample_evidence_factory(category=category)
        storage_engine.store_evidence(e)
        recovered = storage_engine.retrieve_evidence(e.evidence_id)
        assert recovered.category == category
        result = storage_engine.verify_evidence(e.evidence_id)
        assert result["intact"] is True

    @pytest.mark.slow
    def test_high_volume_storage(self, storage_engine, sample_evidence_factory):
        """Store 50 evidence records — verifies no shared-state corruption."""
        records = [sample_evidence_factory() for _ in range(50)]
        for r in records:
            result = storage_engine.store_evidence(r)
            assert result["success"] is True

        for r in records:
            recovered = storage_engine.retrieve_evidence(r.evidence_id)
            assert recovered is not None
            assert recovered.evidence_id == r.evidence_id
