"""
MongoDB Storage Layer — Encrypted Forensic Evidence Documents
==============================================================
Handles the document-oriented side of forensic storage.

Why MongoDB here?
  - Flexible schema: forensic metadata varies significantly per event type
    (accident vs near-miss vs risk-event have very different metadata fields)
  - Fast document retrieval by case_id / incident_id
  - Native JSON storage aligns with encrypted payload structure
  - GridFS extension for large video storage if needed
  - Horizontal scaling for high-volume evidence ingestion
  - Change streams for real-time audit triggers

Collections:
  evidence_records  → Encrypted ForensicEvidence documents
  forensic_metadata → Encrypted supplementary metadata
  video_hashes      → Video integrity hashes (SHA3-256)

Falls back to in-memory dict store when MongoDB is unavailable (dev/test).
"""

import json
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

from src.crypto.engine import CryptoEngine, EncryptedPayload
from src.models.evidence import (
    AuditAction, AuditEntry, AuditOutcome,
    ForensicEvidence, VideoHash
)
from src.utils.logger import get_logger

logger = get_logger(__name__)


# ─────────────────────────────────────────────────────────
# MongoDB Client Abstraction
# ─────────────────────────────────────────────────────────

class MongoAdapter:
    """
    Thin abstraction that supports both real pymongo and an in-memory
    dict-based mock for development and testing.

    In production: configure MONGO_URI env var and install pymongo.
    In dev/test:   works automatically with in-memory dict store.
    """

    def __init__(self, mongo_config: Optional[Dict] = None):
        self._use_mongo = False
        self._client = None
        self._db = None
        self._mock_store: Dict[str, Dict[str, dict]] = {}
        self._config = mongo_config or {}

        if mongo_config and mongo_config.get("uri"):
            self._try_init_mongo(mongo_config)

        if not self._use_mongo:
            logger.info(
                "MongoDB unavailable or not configured — "
                "using in-memory dict store (dev/test mode)"
            )

    def _try_init_mongo(self, cfg: Dict) -> None:
        try:
            from pymongo import MongoClient
            from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError

            self._client = MongoClient(
                cfg["uri"],
                maxPoolSize=cfg.get("max_pool_size", 10),
                minPoolSize=cfg.get("min_pool_size", 2),
                serverSelectionTimeoutMS=cfg.get("server_selection_timeout_ms", 5000),
            )
            # Test connectivity
            self._client.admin.command("ping")
            self._db = self._client[cfg.get("database", "forensic")]
            self._use_mongo = True
            logger.info(f"MongoDB connected: {cfg.get('uri', '').split('@')[-1]}")
        except ImportError:
            logger.warning("pymongo not installed — using in-memory store.")
        except Exception as e:
            logger.warning(f"MongoDB connection failed ({e}) — using in-memory store.")

    # ── Collection Access ──

    def get_collection(self, collection_name: str):
        """Return a real or mock collection object."""
        if self._use_mongo:
            return self._db[collection_name]
        return MockCollection(self._mock_store, collection_name)

    def is_mongo(self) -> bool:
        return self._use_mongo

    def close(self) -> None:
        if self._client:
            self._client.close()


class MockCollection:
    """
    In-memory mock collection that mirrors the pymongo Collection API.
    Supports: insert_one, find_one, find, update_one, delete_one, count_documents.
    """

    def __init__(self, store: Dict, name: str):
        if name not in store:
            store[name] = {}
        self._data: Dict[str, dict] = store[name]
        self._name = name

    def insert_one(self, document: dict) -> None:
        doc_id = document.get("_id", str(uuid.uuid4()))
        self._data[doc_id] = {**document, "_id": doc_id}

    def find_one(self, query: dict) -> Optional[dict]:
        for doc in self._data.values():
            if self._matches(doc, query):
                return {**doc}
        return None

    def find(self, query: dict = None) -> List[dict]:
        query = query or {}
        return [{**doc} for doc in self._data.values() if self._matches(doc, query)]

    def update_one(self, query: dict, update: dict, upsert: bool = False) -> None:
        for doc_id, doc in self._data.items():
            if self._matches(doc, query):
                if "$set" in update:
                    self._data[doc_id].update(update["$set"])
                return
        if upsert:
            new_doc = {**query, **(update.get("$set", {}))}
            self.insert_one(new_doc)

    def delete_one(self, query: dict) -> None:
        for doc_id, doc in list(self._data.items()):
            if self._matches(doc, query):
                del self._data[doc_id]
                return

    def count_documents(self, query: dict = None) -> int:
        query = query or {}
        return sum(1 for doc in self._data.values() if self._matches(doc, query))

    @staticmethod
    def _matches(doc: dict, query: dict) -> bool:
        for key, value in query.items():
            if doc.get(key) != value:
                return False
        return True


# ─────────────────────────────────────────────────────────
# Evidence Repository
# ─────────────────────────────────────────────────────────

class EvidenceRepository:
    """
    Stores and retrieves encrypted ForensicEvidence documents in MongoDB.

    All data is encrypted before storage using AES-256-GCM.
    The stored document contains only the encrypted payload + minimal
    indexing fields (evidence_id, incident_id, category, stored_at)
    that are needed for queries without revealing sensitive content.
    """

    def __init__(self, adapter: MongoAdapter, crypto: CryptoEngine, collection_name: str = "evidence_records"):
        self._col = adapter.get_collection(collection_name)
        self._crypto = crypto
        self._is_mongo = adapter.is_mongo()
        logger.info(
            f"EvidenceRepository initialized "
            f"({'MongoDB' if self._is_mongo else 'in-memory'}) "
            f"collection='{collection_name}'"
        )

    def store(self, evidence: ForensicEvidence) -> str:
        """
        Encrypt and store a ForensicEvidence record.

        Returns:
            evidence_id of the stored record
        """
        # Encrypt the full evidence dict
        payload = self._crypto.encrypt_evidence(
            evidence.to_dict(),
            evidence.evidence_id,
        )

        # Compute metadata hash for tamper detection
        metadata_hash = self._crypto.hash_dict(evidence.to_dict())

        document = {
            "_id": evidence.evidence_id,
            "evidence_id": evidence.evidence_id,
            "incident_id": evidence.incident_id,
            "category": evidence.category,
            "status": evidence.status,
            "stored_at": evidence.stored_at,
            "metadata_hash": metadata_hash,
            # Encrypted payload — all sensitive data lives here
            "encrypted_payload": payload.to_dict(),
        }

        self._col.insert_one(document)
        logger.info(f"Evidence stored: {evidence.evidence_id} (category={evidence.category})")
        return evidence.evidence_id

    def retrieve(self, evidence_id: str) -> Optional[ForensicEvidence]:
        """
        Retrieve and decrypt a ForensicEvidence record by ID.

        Returns:
            ForensicEvidence if found, None if not found
        Raises:
            ValueError: If decryption fails (tampered data)
        """
        doc = self._col.find_one({"evidence_id": evidence_id})
        if doc is None:
            logger.warning(f"Evidence not found: {evidence_id}")
            return None

        payload = EncryptedPayload.from_dict(doc["encrypted_payload"])
        decrypted = self._crypto.decrypt_evidence(payload, evidence_id)
        return ForensicEvidence.from_dict(decrypted)

    def verify_integrity(self, evidence_id: str) -> Dict:
        """
        Verify the integrity of a stored evidence record.

        Re-derives the metadata hash from the decrypted document and
        compares it to the stored hash. Returns detailed result.

        Returns:
            dict with: intact (bool), stored_hash, computed_hash, detail
        """
        doc = self._col.find_one({"evidence_id": evidence_id})
        if doc is None:
            return {"intact": False, "detail": "Evidence record not found"}

        stored_hash = doc.get("metadata_hash", "")

        try:
            payload = EncryptedPayload.from_dict(doc["encrypted_payload"])
            decrypted = self._crypto.decrypt_evidence(payload, evidence_id)
        except ValueError as e:
            return {
                "intact": False,
                "detail": f"Decryption failed — TAMPER DETECTED: {e}",
                "stored_hash": stored_hash,
                "computed_hash": None,
            }

        computed_hash = self._crypto.hash_dict(decrypted)
        intact = (stored_hash == computed_hash)

        result = {
            "intact": intact,
            "stored_hash": stored_hash,
            "computed_hash": computed_hash,
            "detail": "Integrity verified — no tampering detected" if intact
                      else "TAMPER DETECTED — metadata hash mismatch",
        }
        if intact:
            logger.info(f"Integrity verified OK: {evidence_id}")
        else:
            logger.error(f"TAMPER DETECTED for evidence {evidence_id}")

        return result

    def update_status(self, evidence_id: str, new_status: str) -> bool:
        """Update the status of an evidence record."""
        self._col.update_one(
            {"evidence_id": evidence_id},
            {"$set": {"status": new_status}},
        )
        logger.info(f"Evidence {evidence_id} status → {new_status}")
        return True

    def find_by_incident(self, incident_id: str) -> List[ForensicEvidence]:
        """Retrieve all evidence for a given incident."""
        docs = self._col.find({"incident_id": incident_id})
        results = []
        for doc in docs:
            evidence_id = doc["evidence_id"]
            try:
                payload = EncryptedPayload.from_dict(doc["encrypted_payload"])
                decrypted = self._crypto.decrypt_evidence(payload, evidence_id)
                results.append(ForensicEvidence.from_dict(decrypted))
            except ValueError as e:
                logger.error(f"Skipping tampered evidence {evidence_id}: {e}")
        return results

    def count(self, query: dict = None) -> int:
        return self._col.count_documents(query or {})


# ─────────────────────────────────────────────────────────
# Video Hash Repository
# ─────────────────────────────────────────────────────────

class VideoHashRepository:
    """
    Stores cryptographic hashes of video clips in MongoDB.

    Each VideoHash record proves that a video file existed in a
    specific state at a specific time. Re-hashing the file and
    comparing to this record proves it hasn't been altered.
    """

    def __init__(self, adapter: MongoAdapter, collection_name: str = "video_hashes"):
        self._col = adapter.get_collection(collection_name)
        self._is_mongo = adapter.is_mongo()
        logger.info(
            f"VideoHashRepository initialized "
            f"({'MongoDB' if self._is_mongo else 'in-memory'}) "
            f"collection='{collection_name}'"
        )

    def store(self, video_hash: VideoHash) -> str:
        """Store a VideoHash record."""
        doc = {**video_hash.to_dict(), "_id": video_hash.hash_id}
        self._col.insert_one(doc)
        logger.info(
            f"VideoHash stored: {video_hash.hash_id} "
            f"(evidence={video_hash.evidence_id}, alg={video_hash.algorithm})"
        )
        return video_hash.hash_id

    def get_by_evidence(self, evidence_id: str) -> Optional[VideoHash]:
        """Get the video hash for a specific evidence record."""
        doc = self._col.find_one({"evidence_id": evidence_id})
        if doc is None:
            return None
        return VideoHash.from_dict(doc)

    def get_by_id(self, hash_id: str) -> Optional[VideoHash]:
        doc = self._col.find_one({"hash_id": hash_id})
        if doc is None:
            return None
        return VideoHash.from_dict(doc)

    def mark_verified(self, hash_id: str, verified: bool) -> None:
        """Update verification status after an integrity check."""
        now = datetime.now(timezone.utc).isoformat()
        self._col.update_one(
            {"hash_id": hash_id},
            {"$set": {"is_verified": verified, "verified_at": now}},
        )
