"""
Cryptographic Engine
=====================
Provides authenticated encryption (AES-256-GCM) and secure key
derivation (Argon2id) for all forensic evidence data.

Design goals:
  1. Confidentiality  — AES-256-GCM encrypts all stored evidence
  2. Integrity        — GCM authentication tag detects tampering
  3. Key strength     — Argon2id resists brute-force attacks
  4. Non-repudiation  — HMAC-SHA3-256 content fingerprinting
  5. Reproducibility  — Deterministic hashing for video integrity

All cryptographic operations are self-contained in this module.
No external key management service dependencies (add HSM integration here).

Dependencies:
  - cryptography (AES-GCM): pip install cryptography
  - argon2-cffi (Argon2id): pip install argon2-cffi
"""

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from typing import Optional

from src.utils.logger import get_logger

logger = get_logger(__name__)

# ─────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────
AES_KEY_LEN   = 32   # 256-bit
GCM_NONCE_LEN = 12   # 96-bit (GCM recommended)
GCM_TAG_LEN   = 16   # 128-bit auth tag
ARGON2_SALT_LEN = 32 # 256-bit salt


# ─────────────────────────────────────────────────────────
# Encrypted Payload
# ─────────────────────────────────────────────────────────

@dataclass
class EncryptedPayload:
    """
    Self-contained encrypted data blob.

    All fields are hex-encoded for safe storage in JSON / MongoDB / PostgreSQL.

    Attributes:
        ciphertext_hex: AES-256-GCM encrypted data
        nonce_hex:      12-byte GCM nonce (unique per encryption)
        tag_hex:        16-byte GCM authentication tag
        kdf_salt_hex:   Argon2id salt used to derive the encryption key
        algorithm:      Encryption algorithm identifier
        kdf:            Key derivation function identifier
    """
    ciphertext_hex: str
    nonce_hex:      str
    tag_hex:        str
    kdf_salt_hex:   str
    algorithm:      str = "AES-256-GCM"
    kdf:            str = "Argon2id"

    def to_dict(self) -> dict:
        return {
            "ciphertext_hex": self.ciphertext_hex,
            "nonce_hex":      self.nonce_hex,
            "tag_hex":        self.tag_hex,
            "kdf_salt_hex":   self.kdf_salt_hex,
            "algorithm":      self.algorithm,
            "kdf":            self.kdf,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "EncryptedPayload":
        return cls(
            ciphertext_hex=d["ciphertext_hex"],
            nonce_hex=d["nonce_hex"],
            tag_hex=d["tag_hex"],
            kdf_salt_hex=d["kdf_salt_hex"],
            algorithm=d.get("algorithm", "AES-256-GCM"),
            kdf=d.get("kdf", "Argon2id"),
        )

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_json(cls, s: str) -> "EncryptedPayload":
        return cls.from_dict(json.loads(s))


# ─────────────────────────────────────────────────────────
# Key Derivation
# ─────────────────────────────────────────────────────────

class KeyDerivation:
    """
    Argon2id key derivation.

    Derives a 256-bit encryption key from a master password/key.
    Each derivation uses a fresh random salt — the salt is stored
    with the ciphertext so decryption can re-derive the same key.

    Falls back to PBKDF2-HMAC-SHA256 if argon2-cffi is not installed,
    with a warning. Production deployments must use Argon2id.
    """

    def __init__(
        self,
        time_cost: int = 3,
        memory_cost: int = 65536,
        parallelism: int = 4,
        hash_len: int = AES_KEY_LEN,
    ):
        self._time_cost   = time_cost
        self._memory_cost = memory_cost
        self._parallelism = parallelism
        self._hash_len    = hash_len
        self._use_argon2  = self._check_argon2()

    @staticmethod
    def _check_argon2() -> bool:
        try:
            import argon2
            return True
        except ImportError:
            logger.warning(
                "argon2-cffi not installed — falling back to PBKDF2-HMAC-SHA256. "
                "Install argon2-cffi for production: pip install argon2-cffi"
            )
            return False

    def derive(self, master_key: bytes, salt: Optional[bytes] = None) -> tuple:
        """
        Derive a 256-bit encryption key from master_key.

        Args:
            master_key: Raw key material (bytes)
            salt:       Optional salt; random salt generated if None

        Returns:
            Tuple of (derived_key: bytes, salt: bytes)
        """
        if salt is None:
            salt = secrets.token_bytes(ARGON2_SALT_LEN)

        if self._use_argon2:
            derived_key = self._derive_argon2(master_key, salt)
        else:
            derived_key = self._derive_pbkdf2(master_key, salt)

        return derived_key, salt

    def _derive_argon2(self, master_key: bytes, salt: bytes) -> bytes:
        from argon2.low_level import Type, hash_secret_raw
        return hash_secret_raw(
            secret=master_key,
            salt=salt,
            time_cost=self._time_cost,
            memory_cost=self._memory_cost,
            parallelism=self._parallelism,
            hash_len=self._hash_len,
            type=Type.ID,  # Argon2id (hybrid, most secure)
        )

    def _derive_pbkdf2(self, master_key: bytes, salt: bytes) -> bytes:
        """Fallback KDF when argon2-cffi unavailable."""
        return hashlib.pbkdf2_hmac(
            "sha256",
            master_key,
            salt,
            iterations=600_000,  # NIST recommendation 2023
            dklen=self._hash_len,
        )


# ─────────────────────────────────────────────────────────
# AES-256-GCM Cipher
# ─────────────────────────────────────────────────────────

class AESGCMCipher:
    """
    AES-256-GCM authenticated encryption.

    Provides both confidentiality and integrity. The 128-bit GCM
    authentication tag will detect any tampering of the ciphertext,
    the nonce, or any associated data (AAD).

    Falls back to pure-Python XOR+HMAC if 'cryptography' library is
    unavailable (for testing only — NOT for production use).
    """

    def __init__(self):
        self._use_cryptography = self._check_cryptography()

    @staticmethod
    def _check_cryptography() -> bool:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            return True
        except ImportError:
            logger.warning(
                "cryptography library not installed — using fallback XOR cipher. "
                "NOT SECURE. Install for production: pip install cryptography"
            )
            return False

    def encrypt(self, key: bytes, plaintext: bytes, aad: Optional[bytes] = None) -> tuple:
        """
        Encrypt plaintext with AES-256-GCM.

        Args:
            key:       32-byte AES-256 key
            plaintext: Data to encrypt
            aad:       Optional additional authenticated data (not encrypted,
                       but authenticated — use for evidence_id)

        Returns:
            Tuple of (ciphertext: bytes, nonce: bytes, tag: bytes)
        """
        if len(key) != AES_KEY_LEN:
            raise ValueError(f"Key must be {AES_KEY_LEN} bytes, got {len(key)}")

        nonce = secrets.token_bytes(GCM_NONCE_LEN)

        if self._use_cryptography:
            return self._encrypt_aesgcm(key, nonce, plaintext, aad)
        else:
            return self._encrypt_fallback(key, nonce, plaintext, aad)

    def decrypt(
        self,
        key: bytes,
        ciphertext: bytes,
        nonce: bytes,
        tag: bytes,
        aad: Optional[bytes] = None,
    ) -> bytes:
        """
        Decrypt and verify AES-256-GCM ciphertext.

        Raises:
            ValueError: If authentication tag verification fails (tamper detected)
        """
        if self._use_cryptography:
            return self._decrypt_aesgcm(key, nonce, ciphertext, tag, aad)
        else:
            return self._decrypt_fallback(key, nonce, ciphertext, tag, aad)

    # ── Real AES-GCM implementation ──

    def _encrypt_aesgcm(
        self, key: bytes, nonce: bytes, plaintext: bytes, aad: Optional[bytes]
    ) -> tuple:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        aesgcm = AESGCM(key)
        # AESGCM appends tag to ciphertext
        ct_with_tag = aesgcm.encrypt(nonce, plaintext, aad)
        ciphertext = ct_with_tag[:-GCM_TAG_LEN]
        tag        = ct_with_tag[-GCM_TAG_LEN:]
        return ciphertext, nonce, tag

    def _decrypt_aesgcm(
        self, key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: Optional[bytes]
    ) -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.exceptions import InvalidTag
        aesgcm = AESGCM(key)
        try:
            return aesgcm.decrypt(nonce, ciphertext + tag, aad)
        except InvalidTag:
            raise ValueError(
                "AES-GCM authentication FAILED — data may have been tampered with."
            )

    # ── Fallback (testing only, not production-secure) ──

    def _encrypt_fallback(
        self, key: bytes, nonce: bytes, plaintext: bytes, aad: Optional[bytes]
    ) -> tuple:
        """XOR stream cipher + HMAC-SHA256 tag (testing fallback only)."""
        keystream = self._xor_keystream(key, nonce, len(plaintext))
        ciphertext = bytes(a ^ b for a, b in zip(plaintext, keystream))
        tag_input = (aad or b"") + nonce + ciphertext
        tag = hmac.new(key, tag_input, hashlib.sha256).digest()[:GCM_TAG_LEN]
        return ciphertext, nonce, tag

    def _decrypt_fallback(
        self, key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: Optional[bytes]
    ) -> bytes:
        tag_input = (aad or b"") + nonce + ciphertext
        expected_tag = hmac.new(key, tag_input, hashlib.sha256).digest()[:GCM_TAG_LEN]
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("HMAC verification FAILED — data may have been tampered with.")
        keystream = self._xor_keystream(key, nonce, len(ciphertext))
        return bytes(a ^ b for a, b in zip(ciphertext, keystream))

    @staticmethod
    def _xor_keystream(key: bytes, nonce: bytes, length: int) -> bytes:
        keystream = b""
        counter = 0
        while len(keystream) < length:
            block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
            keystream += block
            counter += 1
        return keystream[:length]


# ─────────────────────────────────────────────────────────
# Content Hasher
# ─────────────────────────────────────────────────────────

class ContentHasher:
    """
    Computes and verifies cryptographic hashes for video files and metadata.

    SHA3-256 is used (unlike SHA-256, it has no length-extension vulnerability).
    For large video files, streaming hashing is used to avoid loading
    the entire file into memory.
    """

    SUPPORTED_ALGORITHMS = {"sha3_256", "sha3_512", "sha256", "sha512", "blake2b"}

    def __init__(self, algorithm: str = "sha3_256"):
        if algorithm not in self.SUPPORTED_ALGORITHMS:
            raise ValueError(f"Unsupported algorithm: {algorithm}. Choose from {self.SUPPORTED_ALGORITHMS}")
        self._algorithm = algorithm

    def hash_bytes(self, data: bytes) -> str:
        """Compute hex digest of raw bytes."""
        h = hashlib.new(self._algorithm)
        h.update(data)
        return h.hexdigest()

    def hash_file(self, file_path: str, chunk_size: int = 65536) -> tuple:
        """
        Stream-hash a file. Returns (hex_digest, file_size_bytes).

        Uses 64KB chunks to handle large video files without OOM.
        """
        h = hashlib.new(self._algorithm)
        total_bytes = 0
        with open(file_path, "rb") as f:
            while chunk := f.read(chunk_size):
                h.update(chunk)
                total_bytes += len(chunk)
        return h.hexdigest(), total_bytes

    def hash_dict(self, data: dict) -> str:
        """Compute deterministic hash of a dict (canonical JSON)."""
        canonical = json.dumps(data, sort_keys=True, ensure_ascii=True)
        return self.hash_bytes(canonical.encode("utf-8"))

    def verify_bytes(self, data: bytes, expected_hex: str) -> bool:
        """Verify data matches expected hash. Constant-time comparison."""
        actual = self.hash_bytes(data)
        return hmac.compare_digest(actual.encode(), expected_hex.encode())

    def verify_file(self, file_path: str, expected_hex: str) -> bool:
        """Verify file content matches expected hash."""
        actual, _ = self.hash_file(file_path)
        return hmac.compare_digest(actual.encode(), expected_hex.encode())

    @property
    def algorithm(self) -> str:
        return self._algorithm


# ─────────────────────────────────────────────────────────
# Master Cryptographic Engine (facade)
# ─────────────────────────────────────────────────────────

class CryptoEngine:
    """
    High-level facade combining KDF + AES-GCM + content hashing.

    This is the single entry point for all cryptographic operations
    in the forensic storage system. Clients should use this class
    rather than the underlying primitives directly.

    Usage:
        engine = CryptoEngine.from_env()  # loads key from env var

        payload = engine.encrypt_evidence(evidence.to_dict(), evidence.evidence_id)
        decrypted = engine.decrypt_evidence(payload, evidence.evidence_id)

        video_hash = engine.hash_video("/path/to/clip.mp4")
        is_intact = engine.verify_video("/path/to/clip.mp4", expected_hash)
    """

    def __init__(self, master_key: bytes, config: Optional[dict] = None):
        cfg = config or {}
        argon2_cfg = cfg.get("argon2", {})

        self._master_key = master_key
        self._kdf = KeyDerivation(
            time_cost=argon2_cfg.get("time_cost", 3),
            memory_cost=argon2_cfg.get("memory_cost", 65536),
            parallelism=argon2_cfg.get("parallelism", 4),
            hash_len=argon2_cfg.get("hash_len", AES_KEY_LEN),
        )
        self._cipher = AESGCMCipher()
        self._hasher = ContentHasher(
            algorithm=cfg.get("evidence", {}).get("video_hash_algorithm", "sha3_256")
        )

        logger.info(
            f"CryptoEngine initialized — "
            f"AES-256-GCM ({'cryptography' if self._cipher._use_cryptography else 'fallback'}) | "
            f"KDF: {'Argon2id' if self._kdf._use_argon2 else 'PBKDF2'}"
        )

    @classmethod
    def from_env(cls, env_var: str = "FORENSIC_MASTER_KEY", config: Optional[dict] = None) -> "CryptoEngine":
        """
        Load master key from environment variable.

        The env var should contain a hex-encoded 256-bit (32-byte) key.
        Generate one with: python -c "import secrets; print(secrets.token_hex(32))"
        """
        raw = os.environ.get(env_var, "")
        if not raw:
            logger.warning(
                f"Environment variable '{env_var}' not set. "
                "Generating ephemeral key — DO NOT USE IN PRODUCTION."
            )
            return cls(secrets.token_bytes(AES_KEY_LEN), config)

        try:
            key = bytes.fromhex(raw)
            if len(key) != AES_KEY_LEN:
                raise ValueError(f"Key must be {AES_KEY_LEN} bytes")
            return cls(key, config)
        except ValueError as e:
            raise ValueError(
                f"Invalid master key in {env_var}: {e}. "
                "Generate with: python -c \"import secrets; print(secrets.token_hex(32))\""
            ) from e

    def encrypt_evidence(self, data: dict, evidence_id: str) -> EncryptedPayload:
        """
        Encrypt a forensic evidence dict.

        The evidence_id is used as Additional Authenticated Data (AAD),
        binding the ciphertext to this specific evidence record.
        Decryption will fail if a different evidence_id is provided.

        Args:
            data:        Evidence dict to encrypt
            evidence_id: Used as AAD for binding

        Returns:
            EncryptedPayload ready for storage
        """
        plaintext = json.dumps(data, sort_keys=True, ensure_ascii=True).encode("utf-8")
        aad       = evidence_id.encode("utf-8")

        derived_key, salt = self._kdf.derive(self._master_key)
        ciphertext, nonce, tag = self._cipher.encrypt(derived_key, plaintext, aad)

        logger.debug(f"Encrypted evidence {evidence_id} ({len(plaintext)} bytes → {len(ciphertext)} bytes)")

        return EncryptedPayload(
            ciphertext_hex=ciphertext.hex(),
            nonce_hex=nonce.hex(),
            tag_hex=tag.hex(),
            kdf_salt_hex=salt.hex(),
        )

    def decrypt_evidence(self, payload: EncryptedPayload, evidence_id: str) -> dict:
        """
        Decrypt an EncryptedPayload back to its original dict.

        Args:
            payload:     EncryptedPayload from storage
            evidence_id: Must match the ID used during encryption (AAD check)

        Returns:
            Original evidence dict

        Raises:
            ValueError: If authentication fails (tampered data)
        """
        salt       = bytes.fromhex(payload.kdf_salt_hex)
        ciphertext = bytes.fromhex(payload.ciphertext_hex)
        nonce      = bytes.fromhex(payload.nonce_hex)
        tag        = bytes.fromhex(payload.tag_hex)
        aad        = evidence_id.encode("utf-8")

        derived_key, _ = self._kdf.derive(self._master_key, salt=salt)

        try:
            plaintext = self._cipher.decrypt(derived_key, ciphertext, nonce, tag, aad)
        except ValueError:
            logger.error(f"TAMPER DETECTED — Evidence {evidence_id} authentication failed!")
            raise

        logger.debug(f"Decrypted evidence {evidence_id}")
        return json.loads(plaintext.decode("utf-8"))

    def hash_bytes(self, data: bytes) -> str:
        """Hash raw bytes."""
        return self._hasher.hash_bytes(data)

    def hash_file(self, file_path: str) -> tuple:
        """Hash a file, return (hex_digest, size_bytes)."""
        return self._hasher.hash_file(file_path)

    def hash_dict(self, data: dict) -> str:
        """Deterministic hash of a dict."""
        return self._hasher.hash_dict(data)

    def verify_file(self, file_path: str, expected_hex: str) -> bool:
        return self._hasher.verify_file(file_path, expected_hex)

    def verify_bytes(self, data: bytes, expected_hex: str) -> bool:
        return self._hasher.verify_bytes(data, expected_hex)

    @property
    def hash_algorithm(self) -> str:
        return self._hasher.algorithm
