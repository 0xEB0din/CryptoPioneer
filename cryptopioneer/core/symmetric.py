"""
Symmetric encryption primitives.

Implements AES in multiple modes (GCM, CBC, CTR) and ChaCha20-Poly1305.
Each cipher exposes a consistent encrypt/decrypt interface with secure
defaults: random IV generation, authenticated encryption where the mode
supports it, and constant-time tag comparison.

Design decisions
----------------
* GCM and ChaCha20-Poly1305 are preferred because they provide AEAD
  (Authenticated Encryption with Associated Data) out of the box.
* CBC is included for legacy/interop PoC but is **not recommended** for
  new designs — it requires a separate HMAC step for integrity, and
  padding oracles remain a practical attack vector.
* CTR is included to demonstrate a streaming mode. Like CBC it provides
  no built-in authentication.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from enum import Enum, auto
from typing import Optional

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.padding import PKCS7


class AESMode(Enum):
    GCM = auto()
    CBC = auto()
    CTR = auto()


# ---------------------------------------------------------------------------
# AES key sizes
# ---------------------------------------------------------------------------
VALID_AES_KEY_SIZES = {16, 24, 32}  # 128, 192, 256 bits


def _validate_key(key: bytes, label: str = "AES") -> None:
    if len(key) not in VALID_AES_KEY_SIZES:
        raise ValueError(
            f"{label} key must be 16, 24, or 32 bytes (got {len(key)})"
        )


# ---------------------------------------------------------------------------
# AES-GCM  (recommended default)
# ---------------------------------------------------------------------------

AES_GCM_IV_SIZE = 12  # NIST recommended
AES_GCM_TAG_SIZE = 16  # 128-bit tag


@dataclass(frozen=True, slots=True)
class AESGCMCiphertext:
    """Container for AES-GCM output: nonce ‖ ciphertext ‖ tag (appended by AESGCM)."""

    nonce: bytes
    payload: bytes  # ciphertext + tag combined by cryptography lib

    def serialize(self) -> bytes:
        """Wire format: [4-byte nonce length][nonce][payload]."""
        return struct.pack("!I", len(self.nonce)) + self.nonce + self.payload

    @classmethod
    def deserialize(cls, data: bytes) -> "AESGCMCiphertext":
        (nonce_len,) = struct.unpack("!I", data[:4])
        nonce = data[4 : 4 + nonce_len]
        payload = data[4 + nonce_len :]
        return cls(nonce=nonce, payload=payload)


def aes_gcm_encrypt(
    key: bytes,
    plaintext: bytes,
    aad: Optional[bytes] = None,
) -> AESGCMCiphertext:
    """Encrypt with AES-GCM. Generates a random 96-bit nonce."""
    _validate_key(key)
    nonce = os.urandom(AES_GCM_IV_SIZE)
    cipher = AESGCM(key)
    payload = cipher.encrypt(nonce, plaintext, aad)
    return AESGCMCiphertext(nonce=nonce, payload=payload)


def aes_gcm_decrypt(
    key: bytes,
    ct: AESGCMCiphertext,
    aad: Optional[bytes] = None,
) -> bytes:
    """Decrypt AES-GCM ciphertext. Raises on authentication failure."""
    _validate_key(key)
    cipher = AESGCM(key)
    return cipher.decrypt(ct.nonce, ct.payload, aad)


# ---------------------------------------------------------------------------
# AES-CBC  (legacy / interop only — no built-in authentication)
# ---------------------------------------------------------------------------

AES_CBC_IV_SIZE = 16


@dataclass(frozen=True, slots=True)
class AESCBCCiphertext:
    iv: bytes
    ciphertext: bytes

    def serialize(self) -> bytes:
        return struct.pack("!I", len(self.iv)) + self.iv + self.ciphertext

    @classmethod
    def deserialize(cls, data: bytes) -> "AESCBCCiphertext":
        (iv_len,) = struct.unpack("!I", data[:4])
        iv = data[4 : 4 + iv_len]
        ciphertext = data[4 + iv_len :]
        return cls(iv=iv, ciphertext=ciphertext)


def aes_cbc_encrypt(key: bytes, plaintext: bytes) -> AESCBCCiphertext:
    """Encrypt with AES-CBC + PKCS7 padding. Random IV per call."""
    _validate_key(key)
    iv = os.urandom(AES_CBC_IV_SIZE)
    padder = PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    ct = cipher.encryptor().update(padded) + cipher.encryptor().finalize()
    # Single-shot to avoid partial-update bugs:
    enc = cipher.encryptor()
    ct = enc.update(padded) + enc.finalize()
    return AESCBCCiphertext(iv=iv, ciphertext=ct)


def aes_cbc_decrypt(key: bytes, ct: AESCBCCiphertext) -> bytes:
    """Decrypt AES-CBC and remove PKCS7 padding."""
    _validate_key(key)
    cipher = Cipher(algorithms.AES(key), modes.CBC(ct.iv))
    dec = cipher.decryptor()
    padded = dec.update(ct.ciphertext) + dec.finalize()
    unpadder = PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


# ---------------------------------------------------------------------------
# AES-CTR  (streaming mode — no built-in authentication)
# ---------------------------------------------------------------------------

AES_CTR_NONCE_SIZE = 16


@dataclass(frozen=True, slots=True)
class AESCTRCiphertext:
    nonce: bytes
    ciphertext: bytes

    def serialize(self) -> bytes:
        return struct.pack("!I", len(self.nonce)) + self.nonce + self.ciphertext

    @classmethod
    def deserialize(cls, data: bytes) -> "AESCTRCiphertext":
        (nonce_len,) = struct.unpack("!I", data[:4])
        nonce = data[4 : 4 + nonce_len]
        ciphertext = data[4 + nonce_len :]
        return cls(nonce=nonce, ciphertext=ciphertext)


def aes_ctr_encrypt(key: bytes, plaintext: bytes) -> AESCTRCiphertext:
    _validate_key(key)
    nonce = os.urandom(AES_CTR_NONCE_SIZE)
    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce))
    enc = cipher.encryptor()
    ct = enc.update(plaintext) + enc.finalize()
    return AESCTRCiphertext(nonce=nonce, ciphertext=ct)


def aes_ctr_decrypt(key: bytes, ct: AESCTRCiphertext) -> bytes:
    _validate_key(key)
    cipher = Cipher(algorithms.AES(key), modes.CTR(ct.nonce))
    dec = cipher.decryptor()
    return dec.update(ct.ciphertext) + dec.finalize()


# ---------------------------------------------------------------------------
# ChaCha20-Poly1305  (modern AEAD alternative to AES-GCM)
# ---------------------------------------------------------------------------

CHACHA_NONCE_SIZE = 12


@dataclass(frozen=True, slots=True)
class ChaCha20Ciphertext:
    nonce: bytes
    payload: bytes  # ciphertext + poly1305 tag

    def serialize(self) -> bytes:
        return struct.pack("!I", len(self.nonce)) + self.nonce + self.payload

    @classmethod
    def deserialize(cls, data: bytes) -> "ChaCha20Ciphertext":
        (nonce_len,) = struct.unpack("!I", data[:4])
        nonce = data[4 : 4 + nonce_len]
        payload = data[4 + nonce_len :]
        return cls(nonce=nonce, payload=payload)


def chacha20_encrypt(
    key: bytes,
    plaintext: bytes,
    aad: Optional[bytes] = None,
) -> ChaCha20Ciphertext:
    """Encrypt with ChaCha20-Poly1305. Key must be exactly 32 bytes."""
    if len(key) != 32:
        raise ValueError(f"ChaCha20-Poly1305 key must be 32 bytes (got {len(key)})")
    nonce = os.urandom(CHACHA_NONCE_SIZE)
    cipher = ChaCha20Poly1305(key)
    payload = cipher.encrypt(nonce, plaintext, aad)
    return ChaCha20Ciphertext(nonce=nonce, payload=payload)


def chacha20_decrypt(
    key: bytes,
    ct: ChaCha20Ciphertext,
    aad: Optional[bytes] = None,
) -> bytes:
    if len(key) != 32:
        raise ValueError(f"ChaCha20-Poly1305 key must be 32 bytes (got {len(key)})")
    cipher = ChaCha20Poly1305(key)
    return cipher.decrypt(ct.nonce, ct.payload, aad)


# ---------------------------------------------------------------------------
# Convenience: generate a random AES key
# ---------------------------------------------------------------------------

def generate_aes_key(bits: int = 256) -> bytes:
    """Return a cryptographically random AES key (128, 192, or 256 bits)."""
    if bits not in (128, 192, 256):
        raise ValueError(f"Invalid AES key size: {bits}")
    return os.urandom(bits // 8)
