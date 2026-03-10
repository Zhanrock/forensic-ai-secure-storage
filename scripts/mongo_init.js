// ============================================================
// MongoDB Initialization Script
// Forensic Secure Storage Engine
// ============================================================
// Creates indexes for all forensic collections.
// Run automatically by Docker Compose on first startup.
// ============================================================

db = db.getSiblingDB(process.env.MONGO_INITDB_DATABASE || "forensic_db");

// ── evidence_records ──────────────────────────────────────
db.createCollection("evidence_records");

db.evidence_records.createIndex({ "evidence_id": 1 }, { unique: true });
db.evidence_records.createIndex({ "incident_id": 1 });
db.evidence_records.createIndex({ "category": 1 });
db.evidence_records.createIndex({ "status": 1 });
db.evidence_records.createIndex({ "stored_at": -1 });

print("✅ evidence_records: indexes created");

// ── video_hashes ──────────────────────────────────────────
db.createCollection("video_hashes");

db.video_hashes.createIndex({ "hash_id": 1 }, { unique: true });
db.video_hashes.createIndex({ "evidence_id": 1 });
db.video_hashes.createIndex({ "hex_digest": 1 });
db.video_hashes.createIndex({ "computed_at": -1 });

print("✅ video_hashes: indexes created");

// ── forensic_metadata ─────────────────────────────────────
db.createCollection("forensic_metadata");
db.forensic_metadata.createIndex({ "evidence_id": 1 });

print("✅ forensic_metadata: indexes created");
print("✅ MongoDB initialization complete");
