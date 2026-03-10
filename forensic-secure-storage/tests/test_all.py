"""
Complete Test Suite — Forensic Secure Storage Engine
======================================================
Covers:
  - CryptoEngine (AES-GCM, Argon2/PBKDF2, ContentHasher)
  - Domain Models (ForensicEvidence, VideoHash, AuditEntry, ChainOfCustody)
  - MongoAdapter (in-memory mock)
  - PostgreSQL/SQLite AuditLogRepository
  - EvidenceRepository & VideoHashRepository
  - StorageEngine (full integration)

All tests run with no external services required (in-memory fallbacks).
"""

import json
import os
import sys
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path

# Ensure project root on PYTHONPATH
_ROOT = str(Path(__file__).parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from src.crypto.engine import (
    AESGCMCipher, ContentHasher, CryptoEngine,
    EncryptedPayload, KeyDerivation,
    AES_KEY_LEN, GCM_NONCE_LEN, GCM_TAG_LEN,
)
from src.models.evidence import (
    AuditAction, AuditEntry, AuditOutcome,
    ChainOfCustody, EvidenceCategory, EvidenceStatus,
    ForensicEvidence, VideoHash,
)
from src.storage.mongo_store import (
    EvidenceRepository, MockCollection, MongoAdapter, VideoHashRepository,
)
from src.storage.postgres_store import AuditLogRepository, DatabaseAdapter
from src.storage.engine import StorageEngine


# ─────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────

def make_master_key() -> bytes:
    """32-byte test master key."""
    return b"A" * AES_KEY_LEN


def make_crypto(key: bytes = None) -> CryptoEngine:
    return CryptoEngine(master_key=key or make_master_key())


def make_evidence(**kwargs) -> ForensicEvidence:
    defaults = dict(
        evidence_id=str(uuid.uuid4()),
        incident_id=str(uuid.uuid4()),
        category=EvidenceCategory.ACCIDENT.value,
        model_name="SafetyNet",
        model_version="1.0.0",
        confidence_score=0.97,
        video_clip_path="/evidence/clips/clip_001.mp4",
        metadata={"edge_case": "low_light", "fps": 30},
        created_by="test_user",
    )
    defaults.update(kwargs)
    return ForensicEvidence(**defaults)


def make_storage_engine() -> StorageEngine:
    """Build a fully in-memory StorageEngine for testing."""
    crypto = make_crypto()
    db = DatabaseAdapter(pg_config=None, sqlite_path=":memory:")
    audit_repo = AuditLogRepository(db)
    mongo = MongoAdapter(mongo_config=None)
    evidence_repo = EvidenceRepository(mongo, crypto)
    video_hash_repo = VideoHashRepository(mongo)
    return StorageEngine(crypto, evidence_repo, video_hash_repo, audit_repo)


# ─────────────────────────────────────────────────────────
# 1. Key Derivation Tests
# ─────────────────────────────────────────────────────────

class TestKeyDerivation(unittest.TestCase):

    def setUp(self):
        self.kdf = KeyDerivation()

    def test_derive_returns_correct_length(self):
        key, salt = self.kdf.derive(b"master_key_material")
        self.assertEqual(len(key), AES_KEY_LEN)
        self.assertEqual(len(salt), 32)

    def test_random_salt_different_each_call(self):
        k1, s1 = self.kdf.derive(b"same_key")
        k2, s2 = self.kdf.derive(b"same_key")
        # With different random salts, derived keys must differ
        self.assertNotEqual(s1, s2)
        self.assertNotEqual(k1, k2)

    def test_same_salt_deterministic(self):
        import secrets
        salt = secrets.token_bytes(32)
        k1, _ = self.kdf.derive(b"test_key", salt=salt)
        k2, _ = self.kdf.derive(b"test_key", salt=salt)
        self.assertEqual(k1, k2)

    def test_different_master_keys_different_derived_keys(self):
        import secrets
        salt = secrets.token_bytes(32)
        k1, _ = self.kdf.derive(b"key_AAA", salt=salt)
        k2, _ = self.kdf.derive(b"key_BBB", salt=salt)
        self.assertNotEqual(k1, k2)


# ─────────────────────────────────────────────────────────
# 2. AES-GCM Cipher Tests
# ─────────────────────────────────────────────────────────

class TestAESGCMCipher(unittest.TestCase):

    def setUp(self):
        import secrets
        self.cipher = AESGCMCipher()
        self.key = secrets.token_bytes(AES_KEY_LEN)

    def test_encrypt_returns_three_values(self):
        ct, nonce, tag = self.cipher.encrypt(self.key, b"hello world")
        self.assertIsInstance(ct, bytes)
        self.assertIsInstance(nonce, bytes)
        self.assertIsInstance(tag, bytes)
        self.assertEqual(len(nonce), GCM_NONCE_LEN)
        self.assertEqual(len(tag), GCM_TAG_LEN)

    def test_encrypt_decrypt_roundtrip(self):
        plaintext = b"Forensic evidence data - sensitive content"
        ct, nonce, tag = self.cipher.encrypt(self.key, plaintext)
        recovered = self.cipher.decrypt(self.key, ct, nonce, tag)
        self.assertEqual(recovered, plaintext)

    def test_encrypt_decrypt_with_aad(self):
        plaintext = b"Evidence metadata"
        aad = b"evidence_id_12345"
        ct, nonce, tag = self.cipher.encrypt(self.key, plaintext, aad=aad)
        recovered = self.cipher.decrypt(self.key, ct, nonce, tag, aad=aad)
        self.assertEqual(recovered, plaintext)

    def test_wrong_aad_fails_decryption(self):
        plaintext = b"Sensitive data"
        ct, nonce, tag = self.cipher.encrypt(self.key, plaintext, aad=b"correct_aad")
        with self.assertRaises(ValueError):
            self.cipher.decrypt(self.key, ct, nonce, tag, aad=b"wrong_aad")

    def test_tampered_ciphertext_fails(self):
        ct, nonce, tag = self.cipher.encrypt(self.key, b"original data")
        tampered_ct = bytes([ct[0] ^ 0xFF]) + ct[1:]  # flip first byte
        with self.assertRaises(ValueError):
            self.cipher.decrypt(self.key, tampered_ct, nonce, tag)

    def test_tampered_tag_fails(self):
        ct, nonce, tag = self.cipher.encrypt(self.key, b"test data")
        bad_tag = bytes([tag[0] ^ 0x01]) + tag[1:]
        with self.assertRaises(ValueError):
            self.cipher.decrypt(self.key, ct, nonce, bad_tag)

    def test_different_plaintexts_produce_different_ciphertexts(self):
        ct1, _, _ = self.cipher.encrypt(self.key, b"data_A")
        ct2, _, _ = self.cipher.encrypt(self.key, b"data_B")
        self.assertNotEqual(ct1, ct2)

    def test_nonce_unique_per_encryption(self):
        _, n1, _ = self.cipher.encrypt(self.key, b"same data")
        _, n2, _ = self.cipher.encrypt(self.key, b"same data")
        self.assertNotEqual(n1, n2)

    def test_wrong_key_length_raises(self):
        with self.assertRaises(ValueError):
            self.cipher.encrypt(b"too_short", b"data")


# ─────────────────────────────────────────────────────────
# 3. ContentHasher Tests
# ─────────────────────────────────────────────────────────

class TestContentHasher(unittest.TestCase):

    def setUp(self):
        self.hasher = ContentHasher(algorithm="sha3_256")

    def test_hash_bytes_returns_hex_string(self):
        digest = self.hasher.hash_bytes(b"test data")
        self.assertIsInstance(digest, str)
        self.assertEqual(len(digest), 64)  # SHA3-256 → 32 bytes → 64 hex chars

    def test_hash_deterministic(self):
        self.assertEqual(
            self.hasher.hash_bytes(b"same data"),
            self.hasher.hash_bytes(b"same data"),
        )

    def test_different_data_different_hash(self):
        self.assertNotEqual(
            self.hasher.hash_bytes(b"data_A"),
            self.hasher.hash_bytes(b"data_B"),
        )

    def test_hash_file(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
            f.write(b"fake video bytes" * 1000)
            path = f.name
        try:
            digest, size = self.hasher.hash_file(path)
            self.assertEqual(len(digest), 64)
            self.assertEqual(size, 16000)
        finally:
            os.unlink(path)

    def test_verify_bytes_correct(self):
        data = b"verify me"
        expected = self.hasher.hash_bytes(data)
        self.assertTrue(self.hasher.verify_bytes(data, expected))

    def test_verify_bytes_tampered(self):
        data = b"original"
        expected = self.hasher.hash_bytes(data)
        self.assertFalse(self.hasher.verify_bytes(b"tampered", expected))

    def test_hash_dict_canonical(self):
        d1 = {"b": 2, "a": 1}
        d2 = {"a": 1, "b": 2}
        self.assertEqual(self.hasher.hash_dict(d1), self.hasher.hash_dict(d2))

    def test_unsupported_algorithm_raises(self):
        with self.assertRaises(ValueError):
            ContentHasher(algorithm="md5")

    def test_verify_file(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".mp4") as f:
            f.write(b"video content bytes")
            path = f.name
        try:
            expected, _ = self.hasher.hash_file(path)
            self.assertTrue(self.hasher.verify_file(path, expected))
            self.assertFalse(self.hasher.verify_file(path, "0" * 64))
        finally:
            os.unlink(path)


# ─────────────────────────────────────────────────────────
# 4. CryptoEngine Tests
# ─────────────────────────────────────────────────────────

class TestCryptoEngine(unittest.TestCase):

    def setUp(self):
        self.engine = make_crypto()
        self.evidence = make_evidence()

    def test_encrypt_returns_payload(self):
        payload = self.engine.encrypt_evidence(
            self.evidence.to_dict(), self.evidence.evidence_id
        )
        self.assertIsInstance(payload, EncryptedPayload)
        self.assertTrue(len(payload.ciphertext_hex) > 0)
        self.assertTrue(len(payload.nonce_hex) > 0)
        self.assertTrue(len(payload.tag_hex) > 0)
        self.assertTrue(len(payload.kdf_salt_hex) > 0)

    def test_encrypt_decrypt_roundtrip(self):
        data = self.evidence.to_dict()
        payload = self.engine.encrypt_evidence(data, self.evidence.evidence_id)
        recovered = self.engine.decrypt_evidence(payload, self.evidence.evidence_id)
        self.assertEqual(recovered["evidence_id"], data["evidence_id"])
        self.assertEqual(recovered["category"], data["category"])
        self.assertEqual(recovered["model_name"], data["model_name"])

    def test_wrong_evidence_id_fails_decryption(self):
        payload = self.engine.encrypt_evidence(
            self.evidence.to_dict(), self.evidence.evidence_id
        )
        with self.assertRaises(ValueError):
            self.engine.decrypt_evidence(payload, "wrong_evidence_id")

    def test_tampered_ciphertext_detected(self):
        payload = self.engine.encrypt_evidence(
            self.evidence.to_dict(), self.evidence.evidence_id
        )
        ct_bytes = bytes.fromhex(payload.ciphertext_hex)
        tampered = (bytes([ct_bytes[0] ^ 0xFF]) + ct_bytes[1:]).hex()
        tampered_payload = EncryptedPayload(
            ciphertext_hex=tampered,
            nonce_hex=payload.nonce_hex,
            tag_hex=payload.tag_hex,
            kdf_salt_hex=payload.kdf_salt_hex,
        )
        with self.assertRaises(ValueError):
            self.engine.decrypt_evidence(tampered_payload, self.evidence.evidence_id)

    def test_payload_serialization_roundtrip(self):
        payload = self.engine.encrypt_evidence(
            self.evidence.to_dict(), self.evidence.evidence_id
        )
        json_str = payload.to_json()
        restored = EncryptedPayload.from_json(json_str)
        self.assertEqual(payload.ciphertext_hex, restored.ciphertext_hex)
        self.assertEqual(payload.nonce_hex, restored.nonce_hex)

    def test_hash_bytes(self):
        h = self.engine.hash_bytes(b"test video data")
        self.assertEqual(len(h), 64)

    def test_hash_dict(self):
        h = self.engine.hash_dict({"key": "value"})
        self.assertEqual(len(h), 64)

    def test_from_env_ephemeral(self):
        os.environ.pop("FORENSIC_MASTER_KEY", None)
        engine = CryptoEngine.from_env("FORENSIC_MASTER_KEY")
        self.assertIsNotNone(engine)

    def test_from_env_with_key(self):
        import secrets
        test_key = secrets.token_hex(32)
        os.environ["FORENSIC_MASTER_KEY"] = test_key
        engine = CryptoEngine.from_env("FORENSIC_MASTER_KEY")
        self.assertIsNotNone(engine)
        del os.environ["FORENSIC_MASTER_KEY"]


# ─────────────────────────────────────────────────────────
# 5. Domain Model Tests
# ─────────────────────────────────────────────────────────

class TestForensicEvidence(unittest.TestCase):

    def test_default_evidence_has_uuid(self):
        e = ForensicEvidence()
        uuid.UUID(e.evidence_id)  # Raises if not valid UUID

    def test_to_dict_and_from_dict(self):
        e = make_evidence()
        d = e.to_dict()
        restored = ForensicEvidence.from_dict(d)
        self.assertEqual(e.evidence_id, restored.evidence_id)
        self.assertEqual(e.category, restored.category)
        self.assertEqual(e.model_name, restored.model_name)

    def test_from_dict_strips_mongo_id(self):
        e = make_evidence()
        d = {**e.to_dict(), "_id": "mongo_internal"}
        restored = ForensicEvidence.from_dict(d)
        self.assertFalse(hasattr(restored, "_id"))

    def test_default_status_active(self):
        e = ForensicEvidence()
        self.assertEqual(e.status, EvidenceStatus.ACTIVE.value)


class TestVideoHash(unittest.TestCase):

    def test_to_dict_and_from_dict(self):
        vh = VideoHash(
            evidence_id=str(uuid.uuid4()),
            algorithm="sha3_256",
            hex_digest="a" * 64,
            file_size_bytes=1024,
        )
        restored = VideoHash.from_dict(vh.to_dict())
        self.assertEqual(vh.hex_digest, restored.hex_digest)
        self.assertEqual(vh.algorithm, restored.algorithm)


class TestAuditEntry(unittest.TestCase):

    def test_to_dict_contains_all_fields(self):
        entry = AuditEntry(
            evidence_id=str(uuid.uuid4()),
            action=AuditAction.STORE.value,
            outcome=AuditOutcome.SUCCESS.value,
            actor="test_user",
            detail="Test store",
        )
        d = entry.to_dict()
        for field in ["audit_id", "evidence_id", "action", "outcome", "actor", "timestamp", "detail"]:
            self.assertIn(field, d)


class TestChainOfCustody(unittest.TestCase):

    def test_integrity_intact_no_tamper(self):
        e = make_evidence()
        entries = [
            AuditEntry(evidence_id=e.evidence_id, action="STORE", outcome="SUCCESS"),
            AuditEntry(evidence_id=e.evidence_id, action="RETRIEVE", outcome="SUCCESS"),
        ]
        chain = ChainOfCustody(evidence=e, video_hash=None, audit_trail=entries)
        self.assertTrue(chain.is_integrity_intact())

    def test_integrity_broken_with_tamper(self):
        e = make_evidence()
        entries = [
            AuditEntry(evidence_id=e.evidence_id, action="STORE", outcome="SUCCESS"),
            AuditEntry(evidence_id=e.evidence_id, action="VERIFY_INTEGRITY", outcome="TAMPER_DETECTED"),
        ]
        chain = ChainOfCustody(evidence=e, video_hash=None, audit_trail=entries)
        self.assertFalse(chain.is_integrity_intact())

    def test_to_dict_structure(self):
        e = make_evidence()
        chain = ChainOfCustody(evidence=e, video_hash=None, audit_trail=[])
        d = chain.to_dict()
        self.assertIn("evidence", d)
        self.assertIn("audit_trail", d)
        self.assertIn("integrity_intact", d)
        self.assertIn("total_audit_entries", d)


# ─────────────────────────────────────────────────────────
# 6. MockCollection Tests
# ─────────────────────────────────────────────────────────

class TestMockCollection(unittest.TestCase):

    def setUp(self):
        self.store: dict = {}
        self.col = MockCollection(self.store, "test_col")

    def test_insert_and_find_one(self):
        self.col.insert_one({"_id": "doc1", "name": "Alice"})
        doc = self.col.find_one({"name": "Alice"})
        self.assertIsNotNone(doc)
        self.assertEqual(doc["name"], "Alice")

    def test_find_returns_list(self):
        self.col.insert_one({"_id": "a", "type": "x"})
        self.col.insert_one({"_id": "b", "type": "x"})
        self.col.insert_one({"_id": "c", "type": "y"})
        results = self.col.find({"type": "x"})
        self.assertEqual(len(results), 2)

    def test_update_one(self):
        self.col.insert_one({"_id": "d1", "status": "active"})
        self.col.update_one({"_id": "d1"}, {"$set": {"status": "archived"}})
        doc = self.col.find_one({"_id": "d1"})
        self.assertEqual(doc["status"], "archived")

    def test_upsert(self):
        self.col.update_one({"_id": "new"}, {"$set": {"val": 1}}, upsert=True)
        doc = self.col.find_one({"_id": "new"})
        self.assertIsNotNone(doc)

    def test_delete_one(self):
        self.col.insert_one({"_id": "del1", "data": "test"})
        self.col.delete_one({"_id": "del1"})
        doc = self.col.find_one({"_id": "del1"})
        self.assertIsNone(doc)

    def test_count_documents(self):
        self.col.insert_one({"_id": "c1", "cat": "a"})
        self.col.insert_one({"_id": "c2", "cat": "a"})
        self.col.insert_one({"_id": "c3", "cat": "b"})
        self.assertEqual(self.col.count_documents({"cat": "a"}), 2)
        self.assertEqual(self.col.count_documents({}), 3)

    def test_find_one_missing_returns_none(self):
        result = self.col.find_one({"_id": "nonexistent"})
        self.assertIsNone(result)


# ─────────────────────────────────────────────────────────
# 7. AuditLogRepository Tests (SQLite)
# ─────────────────────────────────────────────────────────

class TestAuditLogRepository(unittest.TestCase):

    def setUp(self):
        self.db = DatabaseAdapter(pg_config=None, sqlite_path=":memory:")
        self.repo = AuditLogRepository(self.db)

    def _make_entry(self, evidence_id: str, action: str = "STORE", outcome: str = "SUCCESS") -> AuditEntry:
        return AuditEntry(
            evidence_id=evidence_id,
            action=action,
            outcome=outcome,
            actor="test_actor",
            detail="Test entry",
        )

    def test_append_and_retrieve(self):
        eid = str(uuid.uuid4())
        entry = self._make_entry(eid)
        self.repo.append(entry)
        trail = self.repo.get_chain_of_custody(eid)
        self.assertEqual(len(trail), 1)
        self.assertEqual(trail[0].action, "STORE")

    def test_multiple_entries_chronological(self):
        eid = str(uuid.uuid4())
        for action in ["STORE", "RETRIEVE", "VERIFY_INTEGRITY"]:
            self.repo.append(self._make_entry(eid, action=action))
        trail = self.repo.get_chain_of_custody(eid)
        self.assertEqual(len(trail), 3)

    def test_get_tamper_events(self):
        eid = str(uuid.uuid4())
        self.repo.append(self._make_entry(eid, outcome="SUCCESS"))
        self.repo.append(self._make_entry(eid, outcome="TAMPER_DETECTED"))
        tamper_events = self.repo.get_tamper_events()
        self.assertEqual(len(tamper_events), 1)
        self.assertEqual(tamper_events[0].outcome, "TAMPER_DETECTED")

    def test_count_by_action(self):
        eid = str(uuid.uuid4())
        for _ in range(3):
            self.repo.append(self._make_entry(eid, action="RETRIEVE"))
        self.repo.append(self._make_entry(eid, action="STORE"))
        counts = self.repo.count_by_action(eid)
        self.assertEqual(counts["RETRIEVE"], 3)
        self.assertEqual(counts["STORE"], 1)

    def test_upsert_evidence_index(self):
        e = make_evidence()
        self.repo.upsert_evidence_index(e.to_dict())
        # Upsert again (update)
        self.repo.upsert_evidence_index({**e.to_dict(), "status": "archived"})

    def test_different_evidence_ids_separate_trails(self):
        eid1 = str(uuid.uuid4())
        eid2 = str(uuid.uuid4())
        self.repo.append(self._make_entry(eid1))
        self.repo.append(self._make_entry(eid2))
        self.repo.append(self._make_entry(eid2))
        self.assertEqual(len(self.repo.get_chain_of_custody(eid1)), 1)
        self.assertEqual(len(self.repo.get_chain_of_custody(eid2)), 2)


# ─────────────────────────────────────────────────────────
# 8. EvidenceRepository Tests
# ─────────────────────────────────────────────────────────

class TestEvidenceRepository(unittest.TestCase):

    def setUp(self):
        self.crypto = make_crypto()
        self.adapter = MongoAdapter(mongo_config=None)
        self.repo = EvidenceRepository(self.adapter, self.crypto)

    def test_store_and_retrieve(self):
        e = make_evidence()
        self.repo.store(e)
        recovered = self.repo.retrieve(e.evidence_id)
        self.assertIsNotNone(recovered)
        self.assertEqual(recovered.evidence_id, e.evidence_id)
        self.assertEqual(recovered.category, e.category)

    def test_retrieve_nonexistent_returns_none(self):
        result = self.repo.retrieve(str(uuid.uuid4()))
        self.assertIsNone(result)

    def test_all_fields_preserved(self):
        e = make_evidence()
        self.repo.store(e)
        recovered = self.repo.retrieve(e.evidence_id)
        self.assertEqual(recovered.model_name, e.model_name)
        self.assertEqual(recovered.model_version, e.model_version)
        self.assertAlmostEqual(recovered.confidence_score, e.confidence_score)
        self.assertEqual(recovered.metadata, e.metadata)

    def test_verify_integrity_passes(self):
        e = make_evidence()
        self.repo.store(e)
        result = self.repo.verify_integrity(e.evidence_id)
        self.assertTrue(result["intact"])

    def test_verify_integrity_detects_tamper(self):
        """Simulate tamper by corrupting the stored ciphertext."""
        e = make_evidence()
        self.repo.store(e)

        # Directly corrupt the stored ciphertext
        col = self.adapter.get_collection("evidence_records")
        doc = col.find_one({"evidence_id": e.evidence_id})
        payload = doc["encrypted_payload"]
        ct = payload["ciphertext_hex"]
        # Flip first byte
        corrupted = format(int(ct[:2], 16) ^ 0xFF, '02x') + ct[2:]
        payload["ciphertext_hex"] = corrupted
        col.update_one({"evidence_id": e.evidence_id}, {"$set": {"encrypted_payload": payload}})

        result = self.repo.verify_integrity(e.evidence_id)
        self.assertFalse(result["intact"])

    def test_update_status(self):
        e = make_evidence()
        self.repo.store(e)
        self.repo.update_status(e.evidence_id, EvidenceStatus.ARCHIVED.value)

    def test_find_by_incident(self):
        incident_id = str(uuid.uuid4())
        e1 = make_evidence(incident_id=incident_id)
        e2 = make_evidence(incident_id=incident_id)
        e3 = make_evidence()  # different incident
        for e in [e1, e2, e3]:
            self.repo.store(e)
        results = self.repo.find_by_incident(incident_id)
        self.assertEqual(len(results), 2)

    def test_count(self):
        for _ in range(5):
            self.repo.store(make_evidence())
        self.assertEqual(self.repo.count(), 5)


# ─────────────────────────────────────────────────────────
# 9. VideoHashRepository Tests
# ─────────────────────────────────────────────────────────

class TestVideoHashRepository(unittest.TestCase):

    def setUp(self):
        self.adapter = MongoAdapter(mongo_config=None)
        self.repo = VideoHashRepository(self.adapter)

    def test_store_and_get_by_evidence(self):
        eid = str(uuid.uuid4())
        vh = VideoHash(evidence_id=eid, algorithm="sha3_256",
                       hex_digest="a" * 64, file_size_bytes=1024)
        self.repo.store(vh)
        recovered = self.repo.get_by_evidence(eid)
        self.assertIsNotNone(recovered)
        self.assertEqual(recovered.hex_digest, "a" * 64)

    def test_get_by_evidence_nonexistent(self):
        result = self.repo.get_by_evidence(str(uuid.uuid4()))
        self.assertIsNone(result)

    def test_mark_verified(self):
        eid = str(uuid.uuid4())
        vh = VideoHash(evidence_id=eid, algorithm="sha3_256",
                       hex_digest="b" * 64, file_size_bytes=2048)
        self.repo.store(vh)
        self.repo.mark_verified(vh.hash_id, True)


# ─────────────────────────────────────────────────────────
# 10. StorageEngine Integration Tests
# ─────────────────────────────────────────────────────────

class TestStorageEngineIntegration(unittest.TestCase):

    def setUp(self):
        self.engine = make_storage_engine()

    def test_store_and_retrieve(self):
        e = make_evidence()
        result = self.engine.store_evidence(e, actor="test_user")
        self.assertTrue(result["success"])
        self.assertEqual(result["evidence_id"], e.evidence_id)

        recovered = self.engine.retrieve_evidence(e.evidence_id)
        self.assertIsNotNone(recovered)
        self.assertEqual(recovered.category, e.category)

    def test_store_with_video_bytes(self):
        e = make_evidence()
        video = b"fake video content " * 500
        result = self.engine.store_evidence(e, video_bytes=video)
        self.assertTrue(result["success"])
        self.assertIsNotNone(result["video_hash_id"])

    def test_verify_evidence_intact(self):
        e = make_evidence()
        self.engine.store_evidence(e)
        result = self.engine.verify_evidence(e.evidence_id)
        self.assertTrue(result["intact"])

    def test_get_chain_of_custody(self):
        e = make_evidence()
        self.engine.store_evidence(e, actor="Alice")
        self.engine.retrieve_evidence(e.evidence_id, actor="Bob")
        self.engine.verify_evidence(e.evidence_id, actor="Charlie")

        chain = self.engine.get_chain_of_custody(e.evidence_id, actor="Legal")
        self.assertIsNotNone(chain)
        # Audit trail: STORE + RETRIEVE + VERIFY + EXPORT (chain retrieval) + HASH_COMPUTED check
        self.assertGreaterEqual(len(chain.audit_trail), 3)
        self.assertTrue(chain.is_integrity_intact())

    def test_chain_of_custody_has_all_actors(self):
        e = make_evidence()
        self.engine.store_evidence(e, actor="AI_System")
        self.engine.retrieve_evidence(e.evidence_id, actor="Detective_Jones")

        chain = self.engine.get_chain_of_custody(e.evidence_id)
        actors = {entry.actor for entry in chain.audit_trail}
        self.assertIn("AI_System", actors)
        self.assertIn("Detective_Jones", actors)

    def test_update_status_logged(self):
        e = make_evidence()
        self.engine.store_evidence(e)
        self.engine.update_evidence_status(
            e.evidence_id, EvidenceStatus.LEGALLY_HELD.value, actor="Legal_Team"
        )

        chain = self.engine.get_chain_of_custody(e.evidence_id)
        actions = [entry.action for entry in chain.audit_trail]
        self.assertIn(AuditAction.UPDATE_STATUS.value, actions)

    def test_tamper_report_empty_initially(self):
        report = self.engine.get_tamper_report()
        self.assertEqual(report["total_tamper_events"], 0)

    def test_retrieve_nonexistent_returns_none(self):
        result = self.engine.retrieve_evidence(str(uuid.uuid4()))
        self.assertIsNone(result)

    def test_full_lifecycle(self):
        """
        Test the complete evidence lifecycle:
        Store → Retrieve → Verify → Hold → Get Chain
        """
        e = make_evidence(
            category=EvidenceCategory.ACCIDENT.value,
            model_name="SafetyNet v2",
            confidence_score=0.992,
        )
        video = b"accident_video_stream_" * 200

        # 1. Store with video
        store_result = self.engine.store_evidence(
            e, video_bytes=video, actor="AI_Detection_Service"
        )
        self.assertTrue(store_result["success"])

        # 2. Retrieve
        recovered = self.engine.retrieve_evidence(
            e.evidence_id, actor="Investigator_Smith"
        )
        self.assertEqual(recovered.model_name, "SafetyNet v2")

        # 3. Verify
        verify_result = self.engine.verify_evidence(
            e.evidence_id, actor="Forensic_Analyst"
        )
        self.assertTrue(verify_result["intact"])
        self.assertIsNotNone(verify_result["video_integrity"])

        # 4. Legal hold
        self.engine.update_evidence_status(
            e.evidence_id, EvidenceStatus.LEGALLY_HELD.value, actor="Legal_Counsel"
        )

        # 5. Chain of custody
        chain = self.engine.get_chain_of_custody(e.evidence_id, actor="Court_System")
        self.assertGreaterEqual(len(chain.audit_trail), 4)
        self.assertTrue(chain.is_integrity_intact())

        # Verify all actors recorded
        actors = {entry.actor for entry in chain.audit_trail}
        for expected_actor in [
            "AI_Detection_Service", "Investigator_Smith",
            "Forensic_Analyst", "Legal_Counsel",
        ]:
            self.assertIn(expected_actor, actors, f"Missing actor: {expected_actor}")

        # Chain to dict
        chain_dict = chain.to_dict()
        self.assertEqual(chain_dict["total_audit_entries"], len(chain.audit_trail))


if __name__ == "__main__":
    unittest.main(verbosity=2)
