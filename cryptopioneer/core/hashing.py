"""
Cryptographic hash functions and key-derivation functions.

Provides thin wrappers around SHA-2, SHA-3, BLAKE2b, and HMAC,
plus key-derivation via HKDF and PBKDF2.

Why multiple hash families?
---------------------------
* **SHA-256 / SHA-512** — universally supported; mandatory for TLS, X.509,
  JWS, and most compliance frameworks (FIPS 140-2, PCI-DSS).
* **SHA-3 (Keccak)** — structurally different from SHA-2 (sponge vs.
  Merkle-Damgard), so it serves as a hedge if SHA-2 is ever weakened.
* **BLAKE2b** — faster than SHA-3 and SHA-2 on modern CPUs while
  maintaining a strong security margin.  Used in Argon2, WireGuard, etc.

Key derivation
--------------
* **HKDF** — extract-then-expand; ideal when the input keying material
  already has high entropy (e.g., ECDH shared secret).
* **PBKDF2** — password-based; included for completeness, though Argon2
  is preferred for new password hashing (out of scope for this PoC).
"""

from __future__ import annotations

import hmac as _hmac
from typing import Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hashes import SHA256, SHA384, SHA512, SHA3_256, SHA3_512
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


# ---------------------------------------------------------------------------
# One-shot hash helpers
# ---------------------------------------------------------------------------

def _hash_bytes(data: bytes, algorithm: hashes.HashAlgorithm) -> bytes:
    digest = hashes.Hash(algorithm)
    digest.update(data)
    return digest.finalize()


def sha256(data: bytes) -> bytes:
    return _hash_bytes(data, SHA256())


def sha384(data: bytes) -> bytes:
    return _hash_bytes(data, SHA384())


def sha512(data: bytes) -> bytes:
    return _hash_bytes(data, SHA512())


def sha3_256(data: bytes) -> bytes:
    return _hash_bytes(data, SHA3_256())


def sha3_512(data: bytes) -> bytes:
    return _hash_bytes(data, SHA3_512())


def blake2b(data: bytes, digest_size: int = 64) -> bytes:
    """BLAKE2b hash (default 64 = 512 bits).

    Uses stdlib ``hashlib.blake2b`` for variable-length digest support.
    """
    import hashlib

    return hashlib.blake2b(data, digest_size=digest_size).digest()


# ---------------------------------------------------------------------------
# HMAC
# ---------------------------------------------------------------------------

def hmac_sign(
    key: bytes,
    data: bytes,
    algorithm: Optional[hashes.HashAlgorithm] = None,
) -> bytes:
    """Compute HMAC tag (default SHA-256)."""
    h = HMAC(key, algorithm or SHA256())
    h.update(data)
    return h.finalize()


def hmac_verify(
    key: bytes,
    data: bytes,
    tag: bytes,
    algorithm: Optional[hashes.HashAlgorithm] = None,
) -> bool:
    """Constant-time HMAC verification."""
    expected = hmac_sign(key, data, algorithm)
    return _hmac.compare_digest(expected, tag)


# ---------------------------------------------------------------------------
# Key Derivation — HKDF
# ---------------------------------------------------------------------------

def hkdf_derive(
    input_key_material: bytes,
    length: int = 32,
    salt: Optional[bytes] = None,
    info: bytes = b"",
    algorithm: Optional[hashes.HashAlgorithm] = None,
) -> bytes:
    """
    Derive a key using HKDF (extract-then-expand).

    Suitable when the input already has high entropy (e.g., ECDH output).
    """
    kdf = HKDF(
        algorithm=algorithm or SHA256(),
        length=length,
        salt=salt,
        info=info,
    )
    return kdf.derive(input_key_material)


# ---------------------------------------------------------------------------
# Key Derivation — PBKDF2
# ---------------------------------------------------------------------------

DEFAULT_PBKDF2_ITERATIONS = 600_000  # OWASP 2024 recommendation for SHA-256


def pbkdf2_derive(
    password: bytes,
    salt: bytes,
    length: int = 32,
    iterations: int = DEFAULT_PBKDF2_ITERATIONS,
    algorithm: Optional[hashes.HashAlgorithm] = None,
) -> bytes:
    """Derive a key from a password using PBKDF2-HMAC (default SHA-256)."""
    kdf = PBKDF2HMAC(
        algorithm=algorithm or SHA256(),
        length=length,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password)
