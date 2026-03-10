-- ============================================================
-- Migration: V1__initial_schema.sql
-- Forensic Secure Storage Engine — Initial Schema
-- ============================================================
-- Run order: V1 → V2 → ...
-- Compatible with: PostgreSQL 14+
-- ============================================================

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "pgcrypto";    -- gen_random_uuid()
CREATE EXTENSION IF NOT EXISTS "pg_trgm";     -- text search on metadata

-- Forensic schema
CREATE SCHEMA IF NOT EXISTS forensic;

-- ────────────────────────────────────────────────────────
-- Table: forensic.audit_log
-- Immutable audit trail — NO updates, NO deletes in production.
-- Enforce via: GRANT INSERT ON forensic.audit_log TO forensic_app_user;
-- (No UPDATE or DELETE grants)
-- ────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS forensic.audit_log (
    audit_id        UUID          NOT NULL DEFAULT gen_random_uuid(),
    evidence_id     UUID          NOT NULL,
    action          VARCHAR(50)   NOT NULL,
    outcome         VARCHAR(30)   NOT NULL,
    actor           VARCHAR(255)  NOT NULL DEFAULT 'system',
    timestamp       TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    detail          TEXT,
    ip_address      INET,
    metadata        JSONB         NOT NULL DEFAULT '{}',

    -- Primary key on (audit_id, timestamp) for time-based partitioning
    CONSTRAINT pk_audit_log PRIMARY KEY (audit_id),

    CONSTRAINT chk_audit_action CHECK (
        action IN (
            'STORE', 'RETRIEVE', 'VERIFY_INTEGRITY',
            'UPDATE_STATUS', 'EXPORT', 'DELETE',
            'KEY_ROTATION', 'HASH_COMPUTED'
        )
    ),
    CONSTRAINT chk_audit_outcome CHECK (
        outcome IN ('SUCCESS', 'FAILURE', 'TAMPER_DETECTED')
    )
)
-- Partition by month for large deployments (optional)
-- PARTITION BY RANGE (timestamp)
;

-- Performance indexes
CREATE INDEX IF NOT EXISTS idx_audit_evidence_id
    ON forensic.audit_log (evidence_id);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp
    ON forensic.audit_log (timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_audit_outcome
    ON forensic.audit_log (outcome);

-- Partial index: fast lookup of tamper events (rare, but critical)
CREATE INDEX IF NOT EXISTS idx_audit_tamper_events
    ON forensic.audit_log (evidence_id, timestamp)
    WHERE outcome = 'TAMPER_DETECTED';

-- JSONB index for metadata queries
CREATE INDEX IF NOT EXISTS idx_audit_metadata
    ON forensic.audit_log USING GIN (metadata);

-- ────────────────────────────────────────────────────────
-- Table: forensic.evidence_index
-- Lightweight index of evidence records (full data lives in MongoDB).
-- Enables SQL joins, reporting, and legal queries without
-- decrypting the full evidence from MongoDB.
-- ────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS forensic.evidence_index (
    evidence_id     UUID          NOT NULL,
    incident_id     UUID          NOT NULL,
    category        VARCHAR(50)   NOT NULL,
    status          VARCHAR(30)   NOT NULL DEFAULT 'active',
    model_name      VARCHAR(255),
    model_version   VARCHAR(100),
    detected_at     TIMESTAMPTZ   NOT NULL,
    stored_at       TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    created_by      VARCHAR(255)  NOT NULL DEFAULT 'system',
    metadata_hash   VARCHAR(128),               -- SHA3-256 hex (64 chars)
    video_hash_id   UUID,                        -- Reference to MongoDB VideoHash
    retention_until TIMESTAMPTZ,                 -- Evidence retention deadline

    CONSTRAINT pk_evidence_index PRIMARY KEY (evidence_id),
    CONSTRAINT chk_evidence_status CHECK (
        status IN ('active', 'archived', 'under_review', 'legally_held', 'deleted')
    ),
    CONSTRAINT chk_evidence_category CHECK (
        category IN ('accident', 'near_miss', 'risk_event', 'false_alarm', 'unknown')
    )
);

CREATE INDEX IF NOT EXISTS idx_evidence_incident
    ON forensic.evidence_index (incident_id);

CREATE INDEX IF NOT EXISTS idx_evidence_status
    ON forensic.evidence_index (status);

CREATE INDEX IF NOT EXISTS idx_evidence_category
    ON forensic.evidence_index (category);

CREATE INDEX IF NOT EXISTS idx_evidence_detected_at
    ON forensic.evidence_index (detected_at DESC);

-- For retention policy queries
CREATE INDEX IF NOT EXISTS idx_evidence_retention
    ON forensic.evidence_index (retention_until)
    WHERE retention_until IS NOT NULL;

-- ────────────────────────────────────────────────────────
-- Table: forensic.key_registry
-- Track encryption key versions for auditable key rotation.
-- ────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS forensic.key_registry (
    key_id          UUID          NOT NULL DEFAULT gen_random_uuid(),
    key_version     INTEGER       NOT NULL,
    activated_at    TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    rotated_at      TIMESTAMPTZ,
    algorithm       VARCHAR(50)   NOT NULL DEFAULT 'AES-256-GCM',
    kdf             VARCHAR(50)   NOT NULL DEFAULT 'Argon2id',
    created_by      VARCHAR(255)  NOT NULL DEFAULT 'system',
    notes           TEXT,

    CONSTRAINT pk_key_registry PRIMARY KEY (key_id),
    CONSTRAINT uq_key_version UNIQUE (key_version)
);

-- ────────────────────────────────────────────────────────
-- Views for common queries
-- ────────────────────────────────────────────────────────

-- Chain of custody summary view
CREATE OR REPLACE VIEW forensic.v_chain_of_custody AS
SELECT
    ei.evidence_id,
    ei.incident_id,
    ei.category,
    ei.status,
    ei.model_name,
    ei.model_version,
    ei.detected_at,
    ei.stored_at,
    ei.created_by,
    COUNT(al.audit_id)                          AS total_audit_entries,
    MAX(al.timestamp)                           AS last_activity,
    BOOL_OR(al.outcome = 'TAMPER_DETECTED')     AS tamper_detected,
    COUNT(*) FILTER (WHERE al.action = 'RETRIEVE') AS retrieval_count
FROM forensic.evidence_index ei
LEFT JOIN forensic.audit_log al ON al.evidence_id = ei.evidence_id
GROUP BY
    ei.evidence_id, ei.incident_id, ei.category, ei.status,
    ei.model_name, ei.model_version, ei.detected_at,
    ei.stored_at, ei.created_by;

-- Tamper detection summary
CREATE OR REPLACE VIEW forensic.v_tamper_summary AS
SELECT
    al.evidence_id,
    al.timestamp         AS tamper_detected_at,
    al.actor,
    al.detail,
    al.ip_address,
    ei.category,
    ei.incident_id
FROM forensic.audit_log al
JOIN forensic.evidence_index ei ON ei.evidence_id = al.evidence_id
WHERE al.outcome = 'TAMPER_DETECTED'
ORDER BY al.timestamp DESC;

-- ────────────────────────────────────────────────────────
-- Row-Level Security (Production)
-- Uncomment in production to restrict access per role.
-- ────────────────────────────────────────────────────────

-- ALTER TABLE forensic.audit_log ENABLE ROW LEVEL SECURITY;
-- CREATE POLICY audit_insert_only ON forensic.audit_log
--     FOR INSERT TO forensic_app_user WITH CHECK (true);
-- (No SELECT, UPDATE, DELETE policy for app_user = read-only via admin role)

-- ────────────────────────────────────────────────────────
-- Seed: initial key registry entry
-- ────────────────────────────────────────────────────────
INSERT INTO forensic.key_registry (key_version, algorithm, kdf, notes)
VALUES (1, 'AES-256-GCM', 'Argon2id', 'Initial key version')
ON CONFLICT DO NOTHING;
