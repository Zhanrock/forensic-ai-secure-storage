# 🔐 Cryptographic Secure Storage for Forensic AI Evidence

[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![Tests](https://img.shields.io/badge/tests-73%20passing-brightgreen.svg)](tests/)
[![AES-256-GCM](https://img.shields.io/badge/encryption-AES--256--GCM-red.svg)](src/crypto/engine.py)
[![Argon2id](https://img.shields.io/badge/KDF-Argon2id-orange.svg)](src/crypto/engine.py)
[![PostgreSQL](https://img.shields.io/badge/audit_log-PostgreSQL%2016-336791.svg)](src/storage/postgres_store.py)
[![MongoDB](https://img.shields.io/badge/evidence-MongoDB%207-47A248.svg)](src/storage/mongo_store.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A production-grade cryptographic storage engine that ensures AI-detected safety incidents are stored with **immutable timestamps**, **tamper-proof encryption**, and a **legally defensible chain of custody** — suitable for use as forensic evidence in legal proceedings.

> **Built for safety-critical AI deployments** where video evidence of accidents or risk events must be proven unaltered since capture.

---

## 🎯 Project Overview

| Attribute | Detail |
|-----------|--------|
| **Encryption** | AES-256-GCM (authenticated encryption) |
| **Key Derivation** | Argon2id (memory-hard, brute-force resistant) |
| **Video Integrity** | SHA3-256 content hashing (tamper detection) |
| **Audit Log** | PostgreSQL — immutable, append-only |
| **Evidence Storage** | MongoDB — encrypted document store |
| **Legal Output** | Full chain of custody with all actors, timestamps, and integrity proofs |
| **Tests** | 73 passing across 10 test classes |

---

## 🏗️ Architecture

```
forensic-secure-storage/
│
├── src/
│   ├── crypto/
│   │   └── engine.py          ← AES-256-GCM + Argon2id + SHA3-256
│   ├── models/
│   │   └── evidence.py        ← ForensicEvidence, VideoHash, AuditEntry, ChainOfCustody
│   ├── storage/
│   │   ├── engine.py          ← StorageEngine (main facade — use this)
│   │   ├── mongo_store.py     ← MongoDB: encrypted evidence documents
│   │   └── postgres_store.py  ← PostgreSQL: audit log + evidence index
│   └── utils/
│       ├── config_loader.py   ← YAML config with env var substitution
│       └── logger.py          ← Structured rotating file logger
│
├── tests/
│   └── test_all.py            ← 73 tests across all components
│
├── migrations/
│   └── V1__initial_schema.sql ← Full PostgreSQL schema with indexes & views
│
├── scripts/
│   └── mongo_init.js          ← MongoDB index creation script
│
├── configs/
│   └── storage_config.yaml    ← Central configuration
│
├── docker-compose.yml         ← PostgreSQL 16 + MongoDB 7 + pgAdmin
│
└── .github/
    └── workflows/
        └── ci.yml             ← 4-stage CI pipeline
```

---

## 🗄️ Database Design Rationale

### Why PostgreSQL for the Audit Log?

| Requirement | Why PostgreSQL |
|-------------|----------------|
| ACID compliance | Every audit entry is guaranteed to be committed atomically — no partial writes |
| Immutability | Row-Level Security + no UPDATE/DELETE grants = append-only in production |
| Legal queries | Complex SQL joins for chain-of-custody reports across time ranges |
| Type safety | Strongly typed schema prevents corrupt audit entries |
| Views | `v_chain_of_custody` and `v_tamper_summary` built-in for legal teams |

### Why MongoDB for Evidence Documents?

| Requirement | Why MongoDB |
|-------------|-------------|
| Flexible schema | Accident metadata looks very different from near-miss metadata — JSONB in a rigid SQL table would be awkward |
| Encrypted blobs | Native JSON storage aligns perfectly with the `EncryptedPayload` structure |
| Incident grouping | Fast document retrieval by `incident_id` or `category` |
| Scale | High-volume evidence ingestion scales horizontally |
| Future: GridFS | Can store actual video files if needed without schema changes |

---

## 🔐 Cryptographic Design

```
Video Bytes ──────────────────────────────────── SHA3-256 ──→ VideoHash (MongoDB)
                                                                    │
Evidence Dict ──→ JSON serialise ──→ AES-256-GCM encrypt ──→ EncryptedPayload (MongoDB)
                                         ↑
                         Argon2id(master_key, random_salt) → 256-bit key
                                         ↑
                              FORENSIC_MASTER_KEY env var
```

**AES-256-GCM properties:**
- **Confidentiality** — 256-bit key makes brute-force computationally infeasible
- **Integrity** — 128-bit authentication tag detects any modification of ciphertext
- **AAD binding** — `evidence_id` used as Additional Authenticated Data: the ciphertext is cryptographically bound to its record ID; it cannot be moved to a different record

**Argon2id properties:**
- **Memory-hard** — 64MB RAM required per hash, making GPU-based attacks expensive
- **Time-hard** — 3 iterations, ~300ms per derivation on modern hardware
- **Salt-per-encryption** — fresh random 256-bit salt for every encryption operation prevents rainbow table attacks

---

## 🚀 Quick Start

### 1. Clone & Install

```bash
git clone https://github.com/your-org/forensic-secure-storage.git
cd forensic-secure-storage

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Start Databases

```bash
# Start PostgreSQL + MongoDB
docker compose up -d

# With pgAdmin GUI (http://localhost:5050)
docker compose --profile tools up -d
```

### 3. Configure Environment

```bash
# Generate a secure master key
python3 -c "import secrets; print(secrets.token_hex(32))"

# Set required environment variables
export FORENSIC_MASTER_KEY="your-64-char-hex-key-here"

# Database connections (optional — falls back to SQLite/in-memory without these)
export POSTGRES_HOST=localhost
export POSTGRES_USER=forensic_user
export POSTGRES_PASSWORD=forensic_pass
export POSTGRES_DB=forensic_db
export MONGO_URI=mongodb://forensic_user:forensic_pass@localhost:27017/
export MONGO_DB=forensic_db
```

Or use a `.env` file:
```bash
cp .env.example .env
# Edit .env with your values
```

### 4. Run Tests

```bash
# All 73 tests (no external services required)
PYTHONPATH=. python3 tests/test_all.py

# With real PostgreSQL + MongoDB
POSTGRES_HOST=localhost MONGO_URI=mongodb://... PYTHONPATH=. python3 tests/test_all.py
```

### 5. Use the Engine

```python
from src.storage.engine import StorageEngine
from src.models.evidence import ForensicEvidence, EvidenceCategory

# Build engine from config
engine = StorageEngine.from_config("configs/storage_config.yaml")

# Create evidence record
evidence = ForensicEvidence(
    category=EvidenceCategory.ACCIDENT.value,
    model_name="SafetyNet",
    model_version="2.1.0",
    confidence_score=0.994,
    video_clip_path="/forensics/clips/incident_20240315_001.mp4",
    metadata={
        "edge_case": "low_light",
        "location": "Warehouse Zone B",
        "camera_id": "CAM-042",
    }
)

# Read video bytes
with open(evidence.video_clip_path, "rb") as f:
    video_bytes = f.read()

# Store with full encryption + video hash
result = engine.store_evidence(
    evidence,
    video_bytes=video_bytes,
    actor="AI_Safety_System_v2",
)
print(f"Stored: {result['evidence_id']}")

# Retrieve (logged in audit trail)
retrieved = engine.retrieve_evidence(
    result['evidence_id'],
    actor="Investigator_Smith"
)

# Verify integrity
verification = engine.verify_evidence(result['evidence_id'])
print(f"Intact: {verification['intact']}")  # True

# Get full chain of custody
chain = engine.get_chain_of_custody(result['evidence_id'])
print(f"Audit entries: {len(chain.audit_trail)}")
print(f"Integrity: {chain.is_integrity_intact()}")

# Export for legal proceedings
import json
print(json.dumps(chain.to_dict(), indent=2, default=str))
```

---

## 📊 Sample Chain of Custody Output

```json
{
  "evidence": {
    "evidence_id": "f3a8c1d2-4e5b-6f7a-8b9c-0d1e2f3a4b5c",
    "incident_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
    "category": "accident",
    "model_name": "SafetyNet",
    "model_version": "2.1.0",
    "confidence_score": 0.994,
    "detected_at": "2024-03-15T14:23:07.891234+00:00",
    "status": "legally_held"
  },
  "video_hash": {
    "algorithm": "sha3_256",
    "hex_digest": "a3f8c2d1e4b5...",
    "file_size_bytes": 2847163,
    "is_verified": true
  },
  "audit_trail": [
    {"action": "HASH_COMPUTED", "actor": "AI_Safety_System_v2", "outcome": "SUCCESS"},
    {"action": "STORE",          "actor": "AI_Safety_System_v2", "outcome": "SUCCESS"},
    {"action": "RETRIEVE",       "actor": "Investigator_Smith",  "outcome": "SUCCESS"},
    {"action": "VERIFY_INTEGRITY","actor": "Forensic_Analyst",   "outcome": "SUCCESS"},
    {"action": "UPDATE_STATUS",  "actor": "Legal_Counsel",       "outcome": "SUCCESS"},
    {"action": "EXPORT",         "actor": "Court_System",        "outcome": "SUCCESS"}
  ],
  "integrity_intact": true,
  "total_audit_entries": 6
}
```

---

## 🗃️ PostgreSQL Schema Highlights

```sql
-- Audit log: immutable append-only
-- NO UPDATE, NO DELETE grants in production
CREATE TABLE forensic.audit_log (
    audit_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    evidence_id UUID NOT NULL,
    action      VARCHAR(50) CHECK (action IN ('STORE','RETRIEVE',...)),
    outcome     VARCHAR(30) CHECK (outcome IN ('SUCCESS','FAILURE','TAMPER_DETECTED')),
    actor       VARCHAR(255) NOT NULL,
    timestamp   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    metadata    JSONB NOT NULL DEFAULT '{}'
);

-- Partial index for fast tamper detection queries
CREATE INDEX idx_audit_tamper_events ON forensic.audit_log (evidence_id, timestamp)
    WHERE outcome = 'TAMPER_DETECTED';

-- Built-in legal view
SELECT * FROM forensic.v_chain_of_custody WHERE evidence_id = '...';
SELECT * FROM forensic.v_tamper_summary;
```

---

## 🗂️ MongoDB Document Structure

Evidence is stored as:
```json
{
  "_id": "evidence-uuid",
  "evidence_id": "evidence-uuid",
  "incident_id": "incident-uuid",
  "category": "accident",
  "status": "active",
  "metadata_hash": "sha3-256-of-original-content",
  "encrypted_payload": {
    "ciphertext_hex": "...",
    "nonce_hex":      "...",
    "tag_hex":        "...",
    "kdf_salt_hex":   "...",
    "algorithm":      "AES-256-GCM",
    "kdf":            "Argon2id"
  }
}
```

Only the `encrypted_payload` contains the sensitive fields. The top-level fields (`category`, `status`, `incident_id`) are needed for MongoDB queries without decryption.

---

## 🧪 Test Results

```
Ran 73 tests in 8.4s — OK

✅ TestKeyDerivation          (4 tests)  — Argon2id/PBKDF2 derivation
✅ TestAESGCMCipher           (9 tests)  — Encrypt/decrypt/tamper detection
✅ TestContentHasher          (9 tests)  — SHA3-256 file/bytes/dict hashing
✅ TestCryptoEngine           (9 tests)  — Full engine roundtrips
✅ TestForensicEvidence       (4 tests)  — Domain model
✅ TestVideoHash              (1 test)   — VideoHash serialization
✅ TestAuditEntry             (1 test)   — AuditEntry serialization
✅ TestChainOfCustody         (3 tests)  — Integrity detection
✅ TestMockCollection         (7 tests)  — In-memory MongoDB mock
✅ TestAuditLogRepository     (6 tests)  — SQLite/PostgreSQL audit log
✅ TestEvidenceRepository     (8 tests)  — Encrypted MongoDB storage
✅ TestVideoHashRepository    (3 tests)  — Video hash storage
✅ TestStorageEngineIntegration (9 tests) — Full end-to-end lifecycle
```

---

## 🔒 Security Considerations

**Production checklist:**
- [ ] Set `FORENSIC_MASTER_KEY` via secrets manager (AWS Secrets Manager, HashiCorp Vault, etc.) — never in `.env` files
- [ ] Grant PostgreSQL app user only `INSERT` on `forensic.audit_log` (no UPDATE/DELETE)
- [ ] Enable PostgreSQL Row-Level Security (uncomment in `V1__initial_schema.sql`)
- [ ] Enable MongoDB authentication and TLS (`ssl=true` in URI)
- [ ] Rotate `FORENSIC_MASTER_KEY` every 90 days and log rotation in `forensic.key_registry`
- [ ] Enable PostgreSQL `pg_audit` extension for database-level audit logging
- [ ] Store `FORENSIC_MASTER_KEY` in HSM for highest-assurance deployments

---

## ⚙️ Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `FORENSIC_MASTER_KEY` | **Yes** | Hex-encoded 32-byte master key for AES-256-GCM |
| `POSTGRES_HOST` | No | PostgreSQL host (fallback: SQLite) |
| `POSTGRES_USER` | No | PostgreSQL username |
| `POSTGRES_PASSWORD` | No | PostgreSQL password |
| `POSTGRES_DB` | No | PostgreSQL database name |
| `MONGO_URI` | No | MongoDB connection URI (fallback: in-memory) |
| `MONGO_DB` | No | MongoDB database name |

---

## 📋 Requirements

- Python 3.9+
- `cryptography` >= 41.0 (AES-256-GCM)
- `argon2-cffi` >= 23.1 (Argon2id)
- `psycopg2-binary` >= 2.9 (PostgreSQL)
- `pymongo` >= 4.6 (MongoDB)
- PostgreSQL 14+ (or SQLite for dev)
- MongoDB 6.0+ (or in-memory mock for dev)

---

## 📄 License

MIT License — see [LICENSE](LICENSE).
