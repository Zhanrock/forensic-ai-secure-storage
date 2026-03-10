"""
Unit Tests — Storage Adapters
================================
Covers: MockCollection, MongoAdapter, DatabaseAdapter, AuditLogRepository,
        EvidenceRepository, VideoHashRepository.

All tests use in-memory fallbacks — no real database required.

Pytest features used:
  @pytest.mark.database      custom marker
  @pytest.mark.security      tamper-detection tests
  @pytest.mark.parametrize   table-driven action/outcome tests
  Fixtures from conftest:    sqlite_db, audit_repo, mongo_adapter,
                             evidence_repo, video_hash_repo,
                             sample_evidence, sample_video_hash, crypto_engine
"""

import json
import uuid

import pytest

from src.models.evidence import (
    AuditAction,
    AuditEntry,
    AuditOutcome,
    EvidenceCategory,
    EvidenceStatus,
    ForensicEvidence,
    VideoHash,
)
from src.storage.mongo_store import MockCollection, MongoAdapter
from src.storage.postgres_store import AuditLogRepository, DatabaseAdapter


# ─────────────────────────────────────────────────────────
# MockCollection
# ─────────────────────────────────────────────────────────

@pytest.mark.database
class TestMockCollection:

    @pytest.fixture()
    def col(self):
        return MockCollection({}, "test")

    def test_insert_and_find_one(self, col):
        col.insert_one({"_id": "d1", "name": "Alice"})
        doc = col.find_one({"name": "Alice"})
        assert doc is not None
        assert doc["name"] == "Alice"

    def test_find_one_missing_returns_none(self, col):
        assert col.find_one({"_id": "nonexistent"}) is None

    def test_find_returns_all_matches(self, col):
        col.insert_one({"_id": "a", "type": "x"})
        col.insert_one({"_id": "b", "type": "x"})
        col.insert_one({"_id": "c", "type": "y"})
        results = col.find({"type": "x"})
        assert len(results) == 2

    def test_find_empty_query_returns_all(self, col):
        col.insert_one({"_id": "1", "v": 1})
        col.insert_one({"_id": "2", "v": 2})
        assert len(col.find({})) == 2

    def test_update_one_set(self, col):
        col.insert_one({"_id": "u1", "status": "active"})
        col.update_one({"_id": "u1"}, {"$set": {"status": "archived"}})
        assert col.find_one({"_id": "u1"})["status"] == "archived"

    def test_upsert_creates_document(self, col):
        col.update_one({"_id": "new"}, {"$set": {"val": 99}}, upsert=True)
        doc = col.find_one({"_id": "new"})
        assert doc is not None

    def test_delete_one(self, col):
        col.insert_one({"_id": "del", "data": "x"})
        col.delete_one({"_id": "del"})
        assert col.find_one({"_id": "del"}) is None

    def test_count_with_filter(self, col):
        for i in range(5):
            col.insert_one({"_id": str(i), "group": "A" if i < 3 else "B"})
        assert col.count_documents({"group": "A"}) == 3
        assert col.count_documents({"group": "B"}) == 2

    def test_count_empty_filter(self, col):
        for i in range(4):
            col.insert_one({"_id": str(i)})
        assert col.count_documents({}) == 4


# ─────────────────────────────────────────────────────────
# MongoAdapter (in-memory fallback)
# ─────────────────────────────────────────────────────────

@pytest.mark.database
class TestMongoAdapter:

    def test_no_config_uses_mock(self):
        adapter = MongoAdapter(mongo_config=None)
        assert not adapter.is_mongo()

    def test_get_collection_returns_mock(self, mongo_adapter):
        col = mongo_adapter.get_collection("test_col")
        assert isinstance(col, MockCollection)

    def test_separate_collections_isolated(self, mongo_adapter):
        col_a = mongo_adapter.get_collection("col_a")
        col_b = mongo_adapter.get_collection("col_b")
        col_a.insert_one({"_id": "shared_id", "src": "a"})
        assert col_b.find_one({"_id": "shared_id"}) is None


# ─────────────────────────────────────────────────────────
# DatabaseAdapter (SQLite)
# ─────────────────────────────────────────────────────────

@pytest.mark.database
class TestDatabaseAdapter:

    def test_no_pg_config_uses_sqlite(self, sqlite_db):
        assert not sqlite_db.is_postgres()

    def test_execute_and_fetchone(self, sqlite_db):
        sqlite_db.execute(
            "CREATE TABLE IF NOT EXISTS t (id TEXT, val INTEGER)"
        )
        sqlite_db.execute("INSERT INTO t VALUES (?, ?)", ("r1", 42))
        row = sqlite_db.fetchone("SELECT * FROM t WHERE id = ?", ("r1",))
        assert row is not None
        assert row["val"] == 42

    def test_fetchall(self, sqlite_db):
        sqlite_db.execute(
            "CREATE TABLE IF NOT EXISTS t2 (id TEXT, group_name TEXT)"
        )
        for i in range(5):
            sqlite_db.execute("INSERT INTO t2 VALUES (?, ?)", (str(i), "G"))
        rows = sqlite_db.fetchall("SELECT * FROM t2 WHERE group_name = ?", ("G",))
        assert len(rows) == 5

    def test_fetchone_missing_returns_none(self, sqlite_db):
        sqlite_db.execute(
            "CREATE TABLE IF NOT EXISTS t3 (id TEXT)"
        )
        assert sqlite_db.fetchone("SELECT * FROM t3 WHERE id = ?", ("nope",)) is None


# ─────────────────────────────────────────────────────────
# AuditLogRepository
# ─────────────────────────────────────────────────────────

@pytest.mark.database
class TestAuditLogRepository:

    def _entry(self, evidence_id: str, action: str = "STORE", outcome: str = "SUCCESS") -> AuditEntry:
        return AuditEntry(
            evidence_id=evidence_id,
            action=action,
            outcome=outcome,
            actor="pytest",
            detail="unit test",
        )

    def test_append_and_get_chain(self, audit_repo, sample_evidence):
        eid = sample_evidence.evidence_id
        audit_repo.append(self._entry(eid, "STORE"))
        trail = audit_repo.get_chain_of_custody(eid)
        assert len(trail) == 1
        assert trail[0].action == "STORE"

    def test_chain_is_chronological(self, audit_repo):
        eid = str(uuid.uuid4())
        for action in ("STORE", "RETRIEVE", "VERIFY_INTEGRITY"):
            audit_repo.append(self._entry(eid, action))
        trail = audit_repo.get_chain_of_custody(eid)
        assert [e.action for e in trail] == ["STORE", "RETRIEVE", "VERIFY_INTEGRITY"]

    def test_get_tamper_events_only_returns_tamper(self, audit_repo):
        eid = str(uuid.uuid4())
        audit_repo.append(self._entry(eid, outcome="SUCCESS"))
        audit_repo.append(self._entry(eid, outcome="TAMPER_DETECTED"))
        tamper_events = audit_repo.get_tamper_events()
        assert all(e.outcome == "TAMPER_DETECTED" for e in tamper_events)
        assert len(tamper_events) == 1

    def test_no_tamper_events_returns_empty(self, audit_repo):
        eid = str(uuid.uuid4())
        audit_repo.append(self._entry(eid, outcome="SUCCESS"))
        assert audit_repo.get_tamper_events() == []

    def test_count_by_action(self, audit_repo):
        eid = str(uuid.uuid4())
        for _ in range(3):
            audit_repo.append(self._entry(eid, action="RETRIEVE"))
        audit_repo.append(self._entry(eid, action="STORE"))
        counts = audit_repo.count_by_action(eid)
        assert counts["RETRIEVE"] == 3
        assert counts["STORE"] == 1

    def test_different_evidence_ids_isolated(self, audit_repo):
        eid1, eid2 = str(uuid.uuid4()), str(uuid.uuid4())
        audit_repo.append(self._entry(eid1))
        audit_repo.append(self._entry(eid2))
        audit_repo.append(self._entry(eid2))
        assert len(audit_repo.get_chain_of_custody(eid1)) == 1
        assert len(audit_repo.get_chain_of_custody(eid2)) == 2

    def test_upsert_evidence_index(self, audit_repo, sample_evidence):
        audit_repo.upsert_evidence_index(sample_evidence.to_dict())
        # Second upsert must not raise
        audit_repo.upsert_evidence_index({
            **sample_evidence.to_dict(), "status": "archived"
        })

    @pytest.mark.parametrize("action", [a.value for a in AuditAction])
    def test_all_actions_stored_and_retrieved(self, audit_repo, action):
        eid = str(uuid.uuid4())
        audit_repo.append(self._entry(eid, action=action))
        trail = audit_repo.get_chain_of_custody(eid)
        assert trail[0].action == action

    @pytest.mark.parametrize("outcome", [o.value for o in AuditOutcome])
    def test_all_outcomes_stored(self, audit_repo, outcome):
        eid = str(uuid.uuid4())
        audit_repo.append(self._entry(eid, outcome=outcome))
        trail = audit_repo.get_chain_of_custody(eid)
        assert trail[0].outcome == outcome


# ─────────────────────────────────────────────────────────
# EvidenceRepository
# ─────────────────────────────────────────────────────────

@pytest.mark.database
class TestEvidenceRepository:

    def test_store_and_retrieve(self, evidence_repo, sample_evidence):
        evidence_repo.store(sample_evidence)
        recovered = evidence_repo.retrieve(sample_evidence.evidence_id)
        assert recovered is not None
        assert recovered.evidence_id == sample_evidence.evidence_id

    def test_retrieve_missing_returns_none(self, evidence_repo):
        assert evidence_repo.retrieve(str(uuid.uuid4())) is None

    def test_all_fields_preserved(self, evidence_repo, sample_evidence):
        evidence_repo.store(sample_evidence)
        r = evidence_repo.retrieve(sample_evidence.evidence_id)
        assert r.model_name == sample_evidence.model_name
        assert r.model_version == sample_evidence.model_version
        assert r.confidence_score == pytest.approx(sample_evidence.confidence_score)
        assert r.metadata == sample_evidence.metadata

    def test_verify_integrity_passes(self, evidence_repo, sample_evidence):
        evidence_repo.store(sample_evidence)
        result = evidence_repo.verify_integrity(sample_evidence.evidence_id)
        assert result["intact"] is True

    @pytest.mark.security
    def test_verify_detects_tampered_ciphertext(self, evidence_repo, sample_evidence):
        evidence_repo.store(sample_evidence)
        # Corrupt the stored ciphertext directly
        col = evidence_repo._col
        doc = col.find_one({"evidence_id": sample_evidence.evidence_id})
        ct = doc["encrypted_payload"]["ciphertext_hex"]
        corrupted = format(int(ct[:2], 16) ^ 0xFF, "02x") + ct[2:]
        doc["encrypted_payload"]["ciphertext_hex"] = corrupted
        col.update_one(
            {"evidence_id": sample_evidence.evidence_id},
            {"$set": {"encrypted_payload": doc["encrypted_payload"]}},
        )
        result = evidence_repo.verify_integrity(sample_evidence.evidence_id)
        assert result["intact"] is False

    def test_verify_missing_returns_not_intact(self, evidence_repo):
        result = evidence_repo.verify_integrity(str(uuid.uuid4()))
        assert result["intact"] is False

    def test_update_status(self, evidence_repo, sample_evidence):
        evidence_repo.store(sample_evidence)
        evidence_repo.update_status(sample_evidence.evidence_id, EvidenceStatus.ARCHIVED.value)

    def test_find_by_incident(self, evidence_repo, sample_evidence_factory):
        incident_id = str(uuid.uuid4())
        e1 = sample_evidence_factory(incident_id=incident_id)
        e2 = sample_evidence_factory(incident_id=incident_id)
        e3 = sample_evidence_factory()  # different incident
        for e in (e1, e2, e3):
            evidence_repo.store(e)
        results = evidence_repo.find_by_incident(incident_id)
        assert len(results) == 2

    def test_count(self, evidence_repo, sample_evidence_factory):
        for _ in range(4):
            evidence_repo.store(sample_evidence_factory())
        assert evidence_repo.count() == 4

    @pytest.mark.parametrize("category", [e.value for e in EvidenceCategory])
    def test_all_categories_survive_roundtrip(self, evidence_repo, sample_evidence_factory, category):
        e = sample_evidence_factory(category=category)
        evidence_repo.store(e)
        recovered = evidence_repo.retrieve(e.evidence_id)
        assert recovered.category == category


# ─────────────────────────────────────────────────────────
# VideoHashRepository
# ─────────────────────────────────────────────────────────

@pytest.mark.database
class TestVideoHashRepository:

    def test_store_and_get_by_evidence(self, video_hash_repo, sample_video_hash):
        video_hash_repo.store(sample_video_hash)
        recovered = video_hash_repo.get_by_evidence(sample_video_hash.evidence_id)
        assert recovered is not None
        assert recovered.hex_digest == sample_video_hash.hex_digest

    def test_get_by_evidence_missing_returns_none(self, video_hash_repo):
        assert video_hash_repo.get_by_evidence(str(uuid.uuid4())) is None

    def test_get_by_id(self, video_hash_repo, sample_video_hash):
        video_hash_repo.store(sample_video_hash)
        recovered = video_hash_repo.get_by_id(sample_video_hash.hash_id)
        assert recovered is not None
        assert recovered.evidence_id == sample_video_hash.evidence_id

    def test_mark_verified(self, video_hash_repo, sample_video_hash):
        video_hash_repo.store(sample_video_hash)
        video_hash_repo.mark_verified(sample_video_hash.hash_id, True)
        # Verify the flag was stored
        recovered = video_hash_repo.get_by_id(sample_video_hash.hash_id)
        assert recovered.is_verified is True

    def test_mark_unverified(self, video_hash_repo, sample_video_hash):
        video_hash_repo.store(sample_video_hash)
        video_hash_repo.mark_verified(sample_video_hash.hash_id, False)
        recovered = video_hash_repo.get_by_id(sample_video_hash.hash_id)
        assert recovered.is_verified is False
