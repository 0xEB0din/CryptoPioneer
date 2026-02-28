"""
Asymmetric (public-key) cryptographic primitives.

Covers RSA and Elliptic Curve (ECDSA / ECDH) operations.  The module
deliberately separates *encryption* use-cases (RSA-OAEP) from *signing*
use-cases (RSA-PSS, ECDSA) because conflating them is a common source
of real-world vulnerabilities.

Key design choices
------------------
* RSA encryption uses OAEP with SHA-256 — PKCS#1 v1.5 padding is
  intentionally excluded because of its susceptibility to
  Bleichenbacher-style attacks.
* RSA signing uses PSS padding (probabilistic, stronger than PKCS#1 v1.5
  signatures in practice).
* ECC defaults to SECP384R1 (NIST P-384) for a balance of security and
  performance.  Curve25519 is available via the key-exchange module for
  ECDH.
* Private keys are always generated with `os.urandom` via the
  `cryptography` backend — no user-supplied entropy.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Union

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils


# ---------------------------------------------------------------------------
# RSA key generation
# ---------------------------------------------------------------------------

DEFAULT_RSA_KEY_SIZE = 4096  # conservative default
DEFAULT_RSA_PUBLIC_EXPONENT = 65537


def generate_rsa_keypair(
    key_size: int = DEFAULT_RSA_KEY_SIZE,
) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Generate an RSA private/public key pair."""
    if key_size < 2048:
        raise ValueError("RSA key size must be >= 2048 bits")
    private_key = rsa.generate_private_key(
        public_exponent=DEFAULT_RSA_PUBLIC_EXPONENT,
        key_size=key_size,
    )
    return private_key, private_key.public_key()


# ---------------------------------------------------------------------------
# RSA-OAEP encryption / decryption
# ---------------------------------------------------------------------------

def _oaep_padding(
    hash_algo: Optional[hashes.HashAlgorithm] = None,
) -> padding.OAEP:
    h = hash_algo or hashes.SHA256()
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=h),
        algorithm=h,
        label=None,
    )


def rsa_encrypt(
    public_key: rsa.RSAPublicKey,
    plaintext: bytes,
    hash_algo: Optional[hashes.HashAlgorithm] = None,
) -> bytes:
    """Encrypt with RSA-OAEP. Plaintext size is limited by key size & hash."""
    return public_key.encrypt(plaintext, _oaep_padding(hash_algo))


def rsa_decrypt(
    private_key: rsa.RSAPrivateKey,
    ciphertext: bytes,
    hash_algo: Optional[hashes.HashAlgorithm] = None,
) -> bytes:
    """Decrypt RSA-OAEP ciphertext."""
    return private_key.decrypt(ciphertext, _oaep_padding(hash_algo))


# ---------------------------------------------------------------------------
# RSA-PSS signing / verification
# ---------------------------------------------------------------------------

def _pss_padding(
    hash_algo: Optional[hashes.HashAlgorithm] = None,
) -> padding.PSS:
    h = hash_algo or hashes.SHA256()
    return padding.PSS(
        mgf=padding.MGF1(h),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def rsa_sign(
    private_key: rsa.RSAPrivateKey,
    message: bytes,
    hash_algo: Optional[hashes.HashAlgorithm] = None,
) -> bytes:
    """Sign a message using RSA-PSS with SHA-256 (default)."""
    h = hash_algo or hashes.SHA256()
    return private_key.sign(message, _pss_padding(h), h)


def rsa_verify(
    public_key: rsa.RSAPublicKey,
    message: bytes,
    signature: bytes,
    hash_algo: Optional[hashes.HashAlgorithm] = None,
) -> bool:
    """Verify an RSA-PSS signature. Returns True on success, False on failure."""
    h = hash_algo or hashes.SHA256()
    try:
        public_key.verify(signature, message, _pss_padding(h), h)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# ECC key generation
# ---------------------------------------------------------------------------

DEFAULT_EC_CURVE = ec.SECP384R1


def generate_ec_keypair(
    curve: Optional[ec.EllipticCurve] = None,
) -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    """Generate an EC private/public key pair (default: NIST P-384)."""
    c = curve or DEFAULT_EC_CURVE()
    private_key = ec.generate_private_key(c)
    return private_key, private_key.public_key()


# ---------------------------------------------------------------------------
# ECDSA signing / verification
# ---------------------------------------------------------------------------

def ecdsa_sign(
    private_key: ec.EllipticCurvePrivateKey,
    message: bytes,
    hash_algo: Optional[hashes.HashAlgorithm] = None,
) -> bytes:
    """Sign with ECDSA. Default hash: SHA-384 (matched to P-384 curve)."""
    h = hash_algo or hashes.SHA384()
    return private_key.sign(message, ec.ECDSA(h))


def ecdsa_verify(
    public_key: ec.EllipticCurvePublicKey,
    message: bytes,
    signature: bytes,
    hash_algo: Optional[hashes.HashAlgorithm] = None,
) -> bool:
    """Verify ECDSA signature. Returns True/False."""
    h = hash_algo or hashes.SHA384()
    try:
        public_key.verify(signature, message, ec.ECDSA(h))
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Key serialization helpers
# ---------------------------------------------------------------------------

def serialize_private_key(
    key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey],
    password: Optional[bytes] = None,
) -> bytes:
    """PEM-encode a private key (optionally encrypted with a passphrase)."""
    enc = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    )


def serialize_public_key(
    key: Union[rsa.RSAPublicKey, ec.EllipticCurvePublicKey],
) -> bytes:
    """PEM-encode a public key."""
    return key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
