"""
Unit Tests — Cryptographic Engine
====================================
Covers: KeyDerivation, AESGCMCipher, ContentHasher, EncryptedPayload,
        CryptoEngine (full facade).

Pytest features used:
  @pytest.mark.crypto          custom marker
  @pytest.mark.security        tamper-detection tests
  @pytest.mark.parametrize     table-driven algorithm / input tests
  pytest.raises                exception assertions with match=
  crypto_engine fixture        session-scoped shared engine (conftest)
  tmp_path fixture             pytest built-in temp directory
  monkeypatch fixture          safe env-var mutation
"""

import hashlib
import secrets

import pytest

from src.crypto.engine import (
    AES_KEY_LEN,
    GCM_NONCE_LEN,
    GCM_TAG_LEN,
    AESGCMCipher,
    ContentHasher,
    CryptoEngine,
    EncryptedPayload,
    KeyDerivation,
)


# ─────────────────────────────────────────────────────────
# KeyDerivation
# ─────────────────────────────────────────────────────────

@pytest.mark.crypto
class TestKeyDerivation:

    @pytest.fixture()
    def kdf(self):
        return KeyDerivation()

    def test_derived_key_length(self, kdf):
        key, salt = kdf.derive(b"master_key")
        assert len(key) == AES_KEY_LEN

    def test_salt_length(self, kdf):
        _, salt = kdf.derive(b"master_key")
        assert len(salt) == 32

    def test_random_salt_unique_per_call(self, kdf):
        _, s1 = kdf.derive(b"same_key")
        _, s2 = kdf.derive(b"same_key")
        assert s1 != s2

    def test_same_salt_deterministic(self, kdf):
        salt = secrets.token_bytes(32)
        k1, _ = kdf.derive(b"key", salt=salt)
        k2, _ = kdf.derive(b"key", salt=salt)
        assert k1 == k2

    def test_different_master_keys_differ(self, kdf):
        salt = secrets.token_bytes(32)
        k1, _ = kdf.derive(b"KEY_A", salt=salt)
        k2, _ = kdf.derive(b"KEY_B", salt=salt)
        assert k1 != k2

    @pytest.mark.parametrize("master_key", [
        b"short",
        b"a" * 32,
        b"\x00" * 32,
        secrets.token_bytes(64),
    ])
    def test_various_key_sizes_accepted(self, kdf, master_key):
        key, _ = kdf.derive(master_key)
        assert len(key) == AES_KEY_LEN


# ─────────────────────────────────────────────────────────
# AESGCMCipher
# ─────────────────────────────────────────────────────────

@pytest.mark.crypto
class TestAESGCMCipher:

    @pytest.fixture()
    def cipher(self):
        return AESGCMCipher()

    @pytest.fixture()
    def key(self):
        return secrets.token_bytes(AES_KEY_LEN)

    def test_encrypt_returns_three_parts(self, cipher, key):
        ct, nonce, tag = cipher.encrypt(key, b"hello world")
        assert isinstance(ct, bytes)
        assert isinstance(nonce, bytes)
        assert isinstance(tag, bytes)

    def test_nonce_is_correct_length(self, cipher, key):
        _, nonce, _ = cipher.encrypt(key, b"data")
        assert len(nonce) == GCM_NONCE_LEN

    def test_tag_is_correct_length(self, cipher, key):
        _, _, tag = cipher.encrypt(key, b"data")
        assert len(tag) == GCM_TAG_LEN

    def test_roundtrip(self, cipher, key):
        plain = b"forensic evidence content"
        ct, nonce, tag = cipher.encrypt(key, plain)
        recovered = cipher.decrypt(key, ct, nonce, tag)
        assert recovered == plain

    def test_roundtrip_with_aad(self, cipher, key):
        plain = b"sensitive metadata"
        aad = b"evidence_id_abc123"
        ct, nonce, tag = cipher.encrypt(key, plain, aad=aad)
        recovered = cipher.decrypt(key, ct, nonce, tag, aad=aad)
        assert recovered == plain

    @pytest.mark.security
    def test_wrong_aad_raises(self, cipher, key):
        ct, nonce, tag = cipher.encrypt(key, b"data", aad=b"correct_aad")
        with pytest.raises(ValueError, match="(?i)tamper|auth|fail"):
            cipher.decrypt(key, ct, nonce, tag, aad=b"wrong_aad")

    @pytest.mark.security
    def test_tampered_ciphertext_raises(self, cipher, key):
        ct, nonce, tag = cipher.encrypt(key, b"original")
        tampered = bytes([ct[0] ^ 0xFF]) + ct[1:]
        with pytest.raises(ValueError):
            cipher.decrypt(key, tampered, nonce, tag)

    @pytest.mark.security
    def test_tampered_tag_raises(self, cipher, key):
        ct, nonce, tag = cipher.encrypt(key, b"original")
        bad_tag = bytes([tag[0] ^ 0x01]) + tag[1:]
        with pytest.raises(ValueError):
            cipher.decrypt(key, ct, nonce, bad_tag)

    @pytest.mark.security
    def test_wrong_key_raises(self, cipher):
        key1 = secrets.token_bytes(AES_KEY_LEN)
        key2 = secrets.token_bytes(AES_KEY_LEN)
        ct, nonce, tag = cipher.encrypt(key1, b"secret data")
        with pytest.raises(ValueError):
            cipher.decrypt(key2, ct, nonce, tag)

    def test_nonce_unique_per_call(self, cipher, key):
        _, n1, _ = cipher.encrypt(key, b"same")
        _, n2, _ = cipher.encrypt(key, b"same")
        assert n1 != n2

    def test_different_plaintexts_different_ciphertexts(self, cipher, key):
        ct1, _, _ = cipher.encrypt(key, b"plaintext_A")
        ct2, _, _ = cipher.encrypt(key, b"plaintext_B")
        assert ct1 != ct2

    def test_short_key_raises(self, cipher):
        with pytest.raises(ValueError):
            cipher.encrypt(b"too_short", b"data")

    @pytest.mark.parametrize("plain", [
        b"",                         # empty
        b"x",                        # single byte
        b"A" * 1000,                 # 1 KB
        b"\x00\xFF" * 512,           # binary data
    ])
    def test_various_plaintext_sizes(self, cipher, key, plain):
        ct, nonce, tag = cipher.encrypt(key, plain)
        assert cipher.decrypt(key, ct, nonce, tag) == plain


# ─────────────────────────────────────────────────────────
# ContentHasher
# ─────────────────────────────────────────────────────────

@pytest.mark.crypto
class TestContentHasher:

    @pytest.fixture()
    def hasher(self):
        return ContentHasher(algorithm="sha3_256")

    def test_hash_bytes_returns_hex_string(self, hasher):
        digest = hasher.hash_bytes(b"test")
        assert isinstance(digest, str)
        assert len(digest) == 64   # SHA3-256 → 32 bytes → 64 hex chars

    def test_hash_deterministic(self, hasher):
        assert hasher.hash_bytes(b"abc") == hasher.hash_bytes(b"abc")

    def test_different_inputs_different_hashes(self, hasher):
        assert hasher.hash_bytes(b"A") != hasher.hash_bytes(b"B")

    def test_hash_file(self, hasher, tmp_path):
        f = tmp_path / "video.bin"
        f.write_bytes(b"fake video content" * 100)
        digest, size = hasher.hash_file(str(f))
        assert len(digest) == 64
        assert size == f.stat().st_size

    def test_hash_file_streaming_matches_bytes(self, hasher, tmp_path):
        data = b"streaming test data" * 500
        f = tmp_path / "stream.bin"
        f.write_bytes(data)
        file_digest, _ = hasher.hash_file(str(f))
        bytes_digest = hasher.hash_bytes(data)
        assert file_digest == bytes_digest

    def test_verify_bytes_correct(self, hasher):
        data = b"verify me"
        assert hasher.verify_bytes(data, hasher.hash_bytes(data))

    @pytest.mark.security
    def test_verify_bytes_tampered(self, hasher):
        data = b"original"
        expected = hasher.hash_bytes(data)
        assert not hasher.verify_bytes(b"tampered", expected)

    def test_hash_dict_canonical_order(self, hasher):
        """Key order must not affect the hash."""
        assert hasher.hash_dict({"b": 2, "a": 1}) == hasher.hash_dict({"a": 1, "b": 2})

    def test_hash_dict_different_content_differs(self, hasher):
        assert hasher.hash_dict({"k": "v1"}) != hasher.hash_dict({"k": "v2"})

    def test_verify_file_pass(self, hasher, tmp_path):
        f = tmp_path / "check.bin"
        f.write_bytes(b"content")
        digest, _ = hasher.hash_file(str(f))
        assert hasher.verify_file(str(f), digest)

    @pytest.mark.security
    def test_verify_file_fail(self, hasher, tmp_path):
        f = tmp_path / "check.bin"
        f.write_bytes(b"content")
        assert not hasher.verify_file(str(f), "0" * 64)

    def test_unsupported_algorithm_raises(self):
        with pytest.raises(ValueError, match="(?i)unsupported"):
            ContentHasher(algorithm="md5")

    @pytest.mark.parametrize("algorithm", [
        "sha3_256", "sha3_512", "sha256", "sha512", "blake2b",
    ])
    def test_supported_algorithms(self, algorithm):
        h = ContentHasher(algorithm=algorithm)
        assert h.hash_bytes(b"test") != ""


# ─────────────────────────────────────────────────────────
# EncryptedPayload
# ─────────────────────────────────────────────────────────

@pytest.mark.crypto
class TestEncryptedPayload:

    @pytest.fixture()
    def payload(self):
        return EncryptedPayload(
            ciphertext_hex="ab" * 32,
            nonce_hex="cd" * 12,
            tag_hex="ef" * 16,
            kdf_salt_hex="12" * 32,
        )

    def test_to_dict_has_all_fields(self, payload):
        d = payload.to_dict()
        for key in ("ciphertext_hex", "nonce_hex", "tag_hex", "kdf_salt_hex", "algorithm", "kdf"):
            assert key in d

    def test_to_dict_from_dict_roundtrip(self, payload):
        restored = EncryptedPayload.from_dict(payload.to_dict())
        assert restored.ciphertext_hex == payload.ciphertext_hex
        assert restored.nonce_hex == payload.nonce_hex
        assert restored.tag_hex == payload.tag_hex
        assert restored.kdf_salt_hex == payload.kdf_salt_hex

    def test_to_json_from_json_roundtrip(self, payload):
        restored = EncryptedPayload.from_json(payload.to_json())
        assert restored.ciphertext_hex == payload.ciphertext_hex
        assert restored.algorithm == payload.algorithm

    def test_algorithm_label(self, payload):
        assert payload.algorithm == "AES-256-GCM"

    def test_kdf_label(self, payload):
        assert payload.kdf == "Argon2id"


# ─────────────────────────────────────────────────────────
# CryptoEngine (full facade)
# ─────────────────────────────────────────────────────────

@pytest.mark.crypto
class TestCryptoEngine:
    """Uses the session-scoped crypto_engine fixture from conftest."""

    def test_encrypt_returns_payload(self, crypto_engine, sample_evidence):
        payload = crypto_engine.encrypt_evidence(
            sample_evidence.to_dict(), sample_evidence.evidence_id
        )
        assert isinstance(payload, EncryptedPayload)
        assert len(payload.ciphertext_hex) > 0

    def test_roundtrip_preserves_all_fields(self, crypto_engine, sample_evidence):
        data = sample_evidence.to_dict()
        payload = crypto_engine.encrypt_evidence(data, sample_evidence.evidence_id)
        recovered = crypto_engine.decrypt_evidence(payload, sample_evidence.evidence_id)
        assert recovered["evidence_id"] == data["evidence_id"]
        assert recovered["category"] == data["category"]
        assert recovered["model_name"] == data["model_name"]
        assert recovered["metadata"] == data["metadata"]

    @pytest.mark.security
    def test_wrong_evidence_id_fails(self, crypto_engine, sample_evidence):
        payload = crypto_engine.encrypt_evidence(
            sample_evidence.to_dict(), sample_evidence.evidence_id
        )
        with pytest.raises(ValueError):
            crypto_engine.decrypt_evidence(payload, "wrong_id_entirely")

    @pytest.mark.security
    def test_tampered_ciphertext_fails(self, crypto_engine, sample_evidence):
        payload = crypto_engine.encrypt_evidence(
            sample_evidence.to_dict(), sample_evidence.evidence_id
        )
        ct = bytes.fromhex(payload.ciphertext_hex)
        tampered = (bytes([ct[0] ^ 0xFF]) + ct[1:]).hex()
        bad_payload = EncryptedPayload(
            ciphertext_hex=tampered,
            nonce_hex=payload.nonce_hex,
            tag_hex=payload.tag_hex,
            kdf_salt_hex=payload.kdf_salt_hex,
        )
        with pytest.raises(ValueError):
            crypto_engine.decrypt_evidence(bad_payload, sample_evidence.evidence_id)

    def test_each_encryption_unique(self, crypto_engine, sample_evidence):
        """Two encryptions of same data must produce different ciphertexts (fresh nonce+salt)."""
        data = sample_evidence.to_dict()
        eid = sample_evidence.evidence_id
        p1 = crypto_engine.encrypt_evidence(data, eid)
        p2 = crypto_engine.encrypt_evidence(data, eid)
        assert p1.ciphertext_hex != p2.ciphertext_hex
        assert p1.nonce_hex != p2.nonce_hex

    def test_hash_bytes(self, crypto_engine):
        h = crypto_engine.hash_bytes(b"test video frame")
        assert isinstance(h, str) and len(h) == 64

    def test_hash_dict_deterministic(self, crypto_engine):
        d = {"key": "value", "num": 42}
        assert crypto_engine.hash_dict(d) == crypto_engine.hash_dict(d)

    def test_verify_bytes(self, crypto_engine):
        data = b"integrity check"
        digest = crypto_engine.hash_bytes(data)
        assert crypto_engine.verify_bytes(data, digest)
        assert not crypto_engine.verify_bytes(b"different", digest)

    def test_from_env_no_key_uses_ephemeral(self, monkeypatch):
        monkeypatch.delenv("FORENSIC_MASTER_KEY", raising=False)
        engine = CryptoEngine.from_env("FORENSIC_MASTER_KEY")
        # Must still work
        payload = engine.encrypt_evidence({"test": "data"}, "test_id")
        recovered = engine.decrypt_evidence(payload, "test_id")
        assert recovered["test"] == "data"

    def test_from_env_with_valid_hex_key(self, monkeypatch):
        hex_key = secrets.token_hex(32)
        monkeypatch.setenv("FORENSIC_MASTER_KEY", hex_key)
        engine = CryptoEngine.from_env("FORENSIC_MASTER_KEY")
        payload = engine.encrypt_evidence({"x": 1}, "eid")
        assert engine.decrypt_evidence(payload, "eid")["x"] == 1

    def test_from_env_bad_hex_raises(self, monkeypatch):
        monkeypatch.setenv("FORENSIC_MASTER_KEY", "not_valid_hex!!!")
        with pytest.raises(ValueError):
            CryptoEngine.from_env("FORENSIC_MASTER_KEY")

    def test_from_env_wrong_key_length_raises(self, monkeypatch):
        # 16 bytes = 32 hex chars — too short for AES-256
        monkeypatch.setenv("FORENSIC_MASTER_KEY", secrets.token_hex(16))
        with pytest.raises(ValueError):
            CryptoEngine.from_env("FORENSIC_MASTER_KEY")
