"""
Domain Models — Forensic Evidence Storage
==========================================

ForensicEvidence  → The core evidence record (stored encrypted in MongoDB)
VideoHash         → Cryptographic hash of a video clip (stored in MongoDB)
AuditEntry        → Immutable audit log row (stored in PostgreSQL)
ChainOfCustody    → Full legal chain linking all interactions with evidence

These are pure dataclasses with no database dependency.
"""

import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


# ─────────────────────────────────────────────────────────
# Enums
# ─────────────────────────────────────────────────────────

class EvidenceCategory(str, Enum):
    ACCIDENT          = "accident"
    NEAR_MISS         = "near_miss"
    RISK_EVENT        = "risk_event"
    FALSE_ALARM       = "false_alarm"
    UNKNOWN           = "unknown"


class EvidenceStatus(str, Enum):
    ACTIVE            = "active"
    ARCHIVED          = "archived"
    UNDER_REVIEW      = "under_review"
    LEGALLY_HELD      = "legally_held"
    DELETED           = "deleted"


class AuditAction(str, Enum):
    STORE             = "STORE"
    RETRIEVE          = "RETRIEVE"
    VERIFY_INTEGRITY  = "VERIFY_INTEGRITY"
    UPDATE_STATUS     = "UPDATE_STATUS"
    EXPORT            = "EXPORT"
    DELETE            = "DELETE"
    KEY_ROTATION      = "KEY_ROTATION"
    HASH_COMPUTED     = "HASH_COMPUTED"


class AuditOutcome(str, Enum):
    SUCCESS           = "SUCCESS"
    FAILURE           = "FAILURE"
    TAMPER_DETECTED   = "TAMPER_DETECTED"


# ─────────────────────────────────────────────────────────
# ForensicEvidence — primary evidence record
# ─────────────────────────────────────────────────────────

@dataclass
class ForensicEvidence:
    """
    A forensic evidence record from an AI safety detection event.

    Stored encrypted in MongoDB. The metadata dict holds all
    AI-specific context (model version, confidence, edge case category, etc.).
    The video_clip_path references the secured video file on disk.

    Attributes:
        evidence_id:      UUID primary key
        incident_id:      Groups multiple evidence records from the same incident
        category:         Type of safety event
        detected_at:      When the AI detected the event (UTC)
        stored_at:        When this record was persisted (UTC)
        model_name:       AI model that flagged this event
        model_version:    Version of the model
        confidence_score: Model's confidence [0.0–1.0]
        video_clip_path:  Path to the associated video file
        video_hash_id:    Reference to the VideoHash record
        metadata:         Flexible additional context
        status:           Lifecycle status
        created_by:       System/user that created the record
    """

    evidence_id:      str = field(default_factory=lambda: str(uuid.uuid4()))
    incident_id:      str = field(default_factory=lambda: str(uuid.uuid4()))
    category:         str = EvidenceCategory.UNKNOWN.value
    detected_at:      str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    stored_at:        str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    model_name:       str = ""
    model_version:    str = ""
    confidence_score: float = 0.0
    video_clip_path:  str = ""
    video_hash_id:    Optional[str] = None
    metadata:         Dict[str, Any] = field(default_factory=dict)
    status:           str = EvidenceStatus.ACTIVE.value
    created_by:       str = "system"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ForensicEvidence":
        # Strip MongoDB internal fields
        data.pop("_id", None)
        # Only keep known fields
        known = {f for f in cls.__dataclass_fields__}
        filtered = {k: v for k, v in data.items() if k in known}
        return cls(**filtered)


# ─────────────────────────────────────────────────────────
# VideoHash — cryptographic integrity record
# ─────────────────────────────────────────────────────────

@dataclass
class VideoHash:
    """
    Cryptographic hash of a video clip.

    Stored in MongoDB alongside evidence. Used to prove that a video
    file has not been altered since it was first stored. The hash is
    computed over the raw bytes of the video file.

    Attributes:
        hash_id:          UUID
        evidence_id:      Links to ForensicEvidence
        algorithm:        Hash algorithm (e.g. sha3_256)
        hex_digest:       Hex-encoded hash value
        file_size_bytes:  Original file size
        computed_at:      When the hash was computed (UTC)
        verified_at:      Last time integrity was verified (nullable)
        is_verified:      Whether last verification passed
    """

    hash_id:          str = field(default_factory=lambda: str(uuid.uuid4()))
    evidence_id:      str = ""
    algorithm:        str = "sha3_256"
    hex_digest:       str = ""
    file_size_bytes:  int = 0
    computed_at:      str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    verified_at:      Optional[str] = None
    is_verified:      bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VideoHash":
        data.pop("_id", None)
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})


# ─────────────────────────────────────────────────────────
# AuditEntry — immutable PostgreSQL audit row
# ─────────────────────────────────────────────────────────

@dataclass
class AuditEntry:
    """
    An immutable audit log entry, persisted to PostgreSQL.

    Every interaction with evidence (store, retrieve, verify, export,
    delete) creates one AuditEntry. This forms the legal chain of
    custody. Rows are never updated or deleted.

    Attributes:
        audit_id:       UUID primary key
        evidence_id:    Evidence record this action concerns
        action:         What operation was performed
        outcome:        SUCCESS / FAILURE / TAMPER_DETECTED
        actor:          Who/what performed the action
        timestamp:      When the action occurred (UTC, immutable)
        detail:         Human-readable description
        ip_address:     Source IP (if applicable)
        metadata:       Additional structured context (JSONB in PG)
    """

    audit_id:    str = field(default_factory=lambda: str(uuid.uuid4()))
    evidence_id: str = ""
    action:      str = AuditAction.STORE.value
    outcome:     str = AuditOutcome.SUCCESS.value
    actor:       str = "system"
    timestamp:   str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    detail:      str = ""
    ip_address:  Optional[str] = None
    metadata:    Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ─────────────────────────────────────────────────────────
# ChainOfCustody — aggregated legal view
# ─────────────────────────────────────────────────────────

@dataclass
class ChainOfCustody:
    """
    Full chain of custody for a forensic evidence record.

    Aggregates the evidence record + its video hash + all audit
    entries in chronological order. This is the complete legal
    dossier for a single piece of evidence.
    """

    evidence:    ForensicEvidence
    video_hash:  Optional[VideoHash]
    audit_trail: List[AuditEntry] = field(default_factory=list)

    def is_integrity_intact(self) -> bool:
        """True if no TAMPER_DETECTED outcome exists in audit trail."""
        return not any(
            e.outcome == AuditOutcome.TAMPER_DETECTED.value
            for e in self.audit_trail
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence": self.evidence.to_dict(),
            "video_hash": self.video_hash.to_dict() if self.video_hash else None,
            "audit_trail": [e.to_dict() for e in self.audit_trail],
            "integrity_intact": self.is_integrity_intact(),
            "total_audit_entries": len(self.audit_trail),
        }
