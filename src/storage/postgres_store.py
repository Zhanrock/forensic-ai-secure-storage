"""
PostgreSQL Storage Layer — Audit Log & Chain of Custody
=========================================================
Handles the structured, ACID-compliant side of forensic storage.

Why PostgreSQL here?
  - ACID transactions guarantee audit log completeness
  - Strong typed schema prevents corrupt audit entries
  - JSONB columns for flexible metadata without schema rigidity
  - Row-level security for multi-tenant deployments
  - Powerful queries for legal chain-of-custody reports
  - pg_audit extension compatibility for database-level auditing

Tables:
  forensic.audit_log      → Every action on every evidence record
  forensic.evidence_index → Lightweight index of evidence IDs + status
  forensic.key_registry   → Track key versions for rotation

Falls back to SQLite when PostgreSQL is unavailable (dev/test mode).
"""

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Generator, List, Optional

from src.models.evidence import AuditAction, AuditEntry, AuditOutcome, EvidenceStatus
from src.utils.logger import get_logger

logger = get_logger(__name__)


# ─────────────────────────────────────────────────────────
# SQL Schema Definitions
# ─────────────────────────────────────────────────────────

POSTGRES_SCHEMA_SQL = """
-- Create forensic schema
CREATE SCHEMA IF NOT EXISTS forensic;

-- Audit log: immutable append-only table
-- No UPDATE, no DELETE permissions in production
CREATE TABLE IF NOT EXISTS forensic.audit_log (
    audit_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    evidence_id     UUID NOT NULL,
    action          VARCHAR(50) NOT NULL,
    outcome         VARCHAR(30) NOT NULL,
    actor           VARCHAR(255) NOT NULL DEFAULT 'system',
    timestamp       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    detail          TEXT,
    ip_address      INET,
    metadata        JSONB DEFAULT '{}',

    -- Constraints
    CONSTRAINT audit_action_valid CHECK (
        action IN ('STORE','RETRIEVE','VERIFY_INTEGRITY','UPDATE_STATUS',
                   'EXPORT','DELETE','KEY_ROTATION','HASH_COMPUTED')
    ),
    CONSTRAINT audit_outcome_valid CHECK (
        outcome IN ('SUCCESS','FAILURE','TAMPER_DETECTED')
    )
);

-- Indexes for common query patterns
CREATE INDEX IF NOT EXISTS idx_audit_evidence_id
    ON forensic.audit_log (evidence_id);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp
    ON forensic.audit_log (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action
    ON forensic.audit_log (action);
CREATE INDEX IF NOT EXISTS idx_audit_tamper
    ON forensic.audit_log (outcome)
    WHERE outcome = 'TAMPER_DETECTED';

-- Evidence index: lightweight registry (full data in MongoDB)
CREATE TABLE IF NOT EXISTS forensic.evidence_index (
    evidence_id     UUID PRIMARY KEY,
    incident_id     UUID NOT NULL,
    category        VARCHAR(50) NOT NULL,
    status          VARCHAR(30) NOT NULL DEFAULT 'active',
    model_name      VARCHAR(255),
    model_version   VARCHAR(100),
    detected_at     TIMESTAMPTZ NOT NULL,
    stored_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by      VARCHAR(255) NOT NULL DEFAULT 'system',
    metadata_hash   VARCHAR(128),    -- SHA3-256 of metadata (tamper check)
    video_hash_id   UUID,            -- Reference to MongoDB VideoHash
    retention_until TIMESTAMPTZ      -- Computed from evidence + retention policy

);

CREATE INDEX IF NOT EXISTS idx_evidence_incident
    ON forensic.evidence_index (incident_id);
CREATE INDEX IF NOT EXISTS idx_evidence_status
    ON forensic.evidence_index (status);
CREATE INDEX IF NOT EXISTS idx_evidence_category
    ON forensic.evidence_index (category);
CREATE INDEX IF NOT EXISTS idx_evidence_detected_at
    ON forensic.evidence_index (detected_at DESC);
"""

SQLITE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_log (
    audit_id     TEXT PRIMARY KEY,
    evidence_id  TEXT NOT NULL,
    action       TEXT NOT NULL,
    outcome      TEXT NOT NULL,
    actor        TEXT NOT NULL DEFAULT 'system',
    timestamp    TEXT NOT NULL,
    detail       TEXT,
    ip_address   TEXT,
    metadata     TEXT DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_audit_evidence_id ON audit_log (evidence_id);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log (timestamp);

CREATE TABLE IF NOT EXISTS evidence_index (
    evidence_id     TEXT PRIMARY KEY,
    incident_id     TEXT NOT NULL,
    category        TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'active',
    model_name      TEXT,
    model_version   TEXT,
    detected_at     TEXT NOT NULL,
    stored_at       TEXT NOT NULL,
    created_by      TEXT NOT NULL DEFAULT 'system',
    metadata_hash   TEXT,
    video_hash_id   TEXT,
    retention_until TEXT
);
"""


# ─────────────────────────────────────────────────────────
# Connection Abstraction
# ─────────────────────────────────────────────────────────

class DatabaseAdapter:
    """
    Thin abstraction layer that supports both PostgreSQL (psycopg2) and
    SQLite (stdlib). PostgreSQL is used in production; SQLite in dev/test.
    """

    def __init__(self, pg_config: Optional[Dict] = None, sqlite_path: str = ":memory:"):
        self._use_postgres = False
        self._pg_config = pg_config
        self._sqlite_path = sqlite_path
        self._sqlite_conn: Optional[sqlite3.Connection] = None
        self._pg_pool = None

        if pg_config and pg_config.get("host"):
            self._try_init_postgres(pg_config)

        if not self._use_postgres:
            logger.info(
                "PostgreSQL unavailable or not configured — using SQLite "
                f"({'in-memory' if sqlite_path == ':memory:' else sqlite_path})"
            )
            self._init_sqlite(sqlite_path)

    def _try_init_postgres(self, cfg: Dict) -> None:
        try:
            import psycopg2
            import psycopg2.pool

            self._pg_pool = psycopg2.pool.ThreadedConnectionPool(
                minconn=cfg.get("pool_min", 2),
                maxconn=cfg.get("pool_max", 10),
                host=cfg.get("host", "localhost"),
                port=cfg.get("port", 5432),
                dbname=cfg.get("database", "forensic"),
                user=cfg.get("username", "postgres"),
                password=cfg.get("password", ""),
                connect_timeout=cfg.get("connect_timeout", 10),
                sslmode=cfg.get("ssl_mode", "prefer"),
            )
            self._use_postgres = True
            logger.info(
                f"PostgreSQL connected: {cfg.get('host')}:{cfg.get('port')}/"
                f"{cfg.get('database')}"
            )
        except ImportError:
            logger.warning("psycopg2 not installed — falling back to SQLite.")
        except Exception as e:
            logger.warning(f"PostgreSQL connection failed ({e}) — falling back to SQLite.")

    def _init_sqlite(self, path: str) -> None:
        self._sqlite_conn = sqlite3.connect(path, check_same_thread=False)
        self._sqlite_conn.row_factory = sqlite3.Row

    @contextmanager
    def get_connection(self):
        """Context manager that yields a database connection."""
        if self._use_postgres:
            conn = self._pg_pool.getconn()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                self._pg_pool.putconn(conn)
        else:
            try:
                yield self._sqlite_conn
                self._sqlite_conn.commit()
            except Exception:
                self._sqlite_conn.rollback()
                raise

    def execute(self, sql: str, params: tuple = ()) -> None:
        """Execute a write statement."""
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute(sql, params)

    def fetchone(self, sql: str, params: tuple = ()) -> Optional[Dict]:
        """Execute a query and return one row as a dict."""
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute(sql, params)
            row = cur.fetchone()
            if row is None:
                return None
            if self._use_postgres:
                cols = [d[0] for d in cur.description]
                return dict(zip(cols, row))
            else:
                return dict(row)

    def fetchall(self, sql: str, params: tuple = ()) -> List[Dict]:
        """Execute a query and return all rows as dicts."""
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute(sql, params)
            rows = cur.fetchall()
            if self._use_postgres:
                cols = [d[0] for d in cur.description]
                return [dict(zip(cols, row)) for row in rows]
            else:
                return [dict(row) for row in rows]

    def is_postgres(self) -> bool:
        return self._use_postgres

    def close(self) -> None:
        if self._use_postgres and self._pg_pool:
            self._pg_pool.closeall()
        elif self._sqlite_conn:
            self._sqlite_conn.close()


# ─────────────────────────────────────────────────────────
# PostgreSQL / SQLite Audit Repository
# ─────────────────────────────────────────────────────────

class AuditLogRepository:
    """
    Repository for the forensic audit log (PostgreSQL/SQLite).

    Append-only by design — no update or delete methods exposed.
    All entries carry a UTC timestamp and are immutable.

    This is the legal chain-of-custody record.
    """

    def __init__(self, db: DatabaseAdapter):
        self._db = db
        self._init_schema()
        logger.info(
            f"AuditLogRepository initialized "
            f"({'PostgreSQL' if db.is_postgres() else 'SQLite'})"
        )

    def _init_schema(self) -> None:
        """Create tables if they don't exist."""
        if self._db.is_postgres():
            # Execute multi-statement PostgreSQL DDL
            with self._db.get_connection() as conn:
                cur = conn.cursor()
                for stmt in POSTGRES_SCHEMA_SQL.split(";"):
                    stmt = stmt.strip()
                    if stmt:
                        try:
                            cur.execute(stmt)
                        except Exception as e:
                            logger.warning(f"DDL warning (non-fatal): {e}")
        else:
            with self._db.get_connection() as conn:
                conn.executescript(SQLITE_SCHEMA_SQL)

    def append(self, entry: AuditEntry) -> None:
        """
        Append an immutable audit entry.

        This is the only write operation exposed — no update, no delete.
        """
        meta_json = json.dumps(entry.metadata, sort_keys=True)

        if self._db.is_postgres():
            sql = """
                INSERT INTO forensic.audit_log
                    (audit_id, evidence_id, action, outcome, actor,
                     timestamp, detail, ip_address, metadata)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
            """
        else:
            sql = """
                INSERT INTO audit_log
                    (audit_id, evidence_id, action, outcome, actor,
                     timestamp, detail, ip_address, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """

        self._db.execute(sql, (
            entry.audit_id,
            entry.evidence_id,
            entry.action,
            entry.outcome,
            entry.actor,
            entry.timestamp,
            entry.detail,
            entry.ip_address,
            meta_json,
        ))
        logger.debug(f"Audit entry appended: {entry.action} on {entry.evidence_id} → {entry.outcome}")

    def get_chain_of_custody(self, evidence_id: str) -> List[AuditEntry]:
        """
        Return all audit entries for an evidence record, chronological order.
        """
        tbl = "forensic.audit_log" if self._db.is_postgres() else "audit_log"
        ph  = "%s" if self._db.is_postgres() else "?"

        rows = self._db.fetchall(
            f"SELECT * FROM {tbl} WHERE evidence_id = {ph} ORDER BY timestamp ASC",
            (evidence_id,),
        )
        return [self._row_to_entry(r) for r in rows]

    def get_tamper_events(self) -> List[AuditEntry]:
        """Return all TAMPER_DETECTED entries across all evidence."""
        tbl = "forensic.audit_log" if self._db.is_postgres() else "audit_log"
        ph  = "%s" if self._db.is_postgres() else "?"

        rows = self._db.fetchall(
            f"SELECT * FROM {tbl} WHERE outcome = {ph} ORDER BY timestamp DESC",
            (AuditOutcome.TAMPER_DETECTED.value,),
        )
        return [self._row_to_entry(r) for r in rows]

    def count_by_action(self, evidence_id: str) -> Dict[str, int]:
        """Return action frequency counts for an evidence record."""
        tbl = "forensic.audit_log" if self._db.is_postgres() else "audit_log"
        ph  = "%s" if self._db.is_postgres() else "?"

        rows = self._db.fetchall(
            f"SELECT action, COUNT(*) as cnt FROM {tbl} WHERE evidence_id = {ph} GROUP BY action",
            (evidence_id,),
        )
        return {r["action"]: r["cnt"] for r in rows}

    def upsert_evidence_index(self, evidence_dict: Dict) -> None:
        """Insert or update the lightweight evidence index."""
        tbl = "forensic.evidence_index" if self._db.is_postgres() else "evidence_index"
        if self._db.is_postgres():
            sql = f"""
                INSERT INTO {tbl}
                    (evidence_id, incident_id, category, status, model_name,
                     model_version, detected_at, stored_at, created_by,
                     metadata_hash, video_hash_id)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (evidence_id) DO UPDATE SET
                    status = EXCLUDED.status,
                    metadata_hash = EXCLUDED.metadata_hash,
                    video_hash_id = EXCLUDED.video_hash_id
            """
        else:
            sql = f"""
                INSERT OR REPLACE INTO {tbl}
                    (evidence_id, incident_id, category, status, model_name,
                     model_version, detected_at, stored_at, created_by,
                     metadata_hash, video_hash_id)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """
        self._db.execute(sql, (
            evidence_dict.get("evidence_id"),
            evidence_dict.get("incident_id"),
            evidence_dict.get("category"),
            evidence_dict.get("status", EvidenceStatus.ACTIVE.value),
            evidence_dict.get("model_name"),
            evidence_dict.get("model_version"),
            evidence_dict.get("detected_at"),
            evidence_dict.get("stored_at"),
            evidence_dict.get("created_by", "system"),
            evidence_dict.get("metadata_hash"),
            evidence_dict.get("video_hash_id"),
        ))

    @staticmethod
    def _row_to_entry(row: Dict) -> AuditEntry:
        meta = row.get("metadata", "{}")
        if isinstance(meta, str):
            meta = json.loads(meta)
        return AuditEntry(
            audit_id=row["audit_id"],
            evidence_id=row["evidence_id"],
            action=row["action"],
            outcome=row["outcome"],
            actor=row["actor"],
            timestamp=str(row["timestamp"]),
            detail=row.get("detail", ""),
            ip_address=row.get("ip_address"),
            metadata=meta,
        )
