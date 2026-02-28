"""
Key exchange protocols.

Implements Elliptic-Curve Diffie-Hellman (ECDH) over NIST P-384 and
X25519, plus a classical finite-field DH for comparison.

The shared secret produced by raw ECDH/DH is **never used directly** as
an encryption key.  All public helpers in this module run the raw output
through HKDF to produce a uniformly random symmetric key, matching the
pattern recommended by NIST SP 800-56C.

Curve selection rationale
-------------------------
* **X25519** — fastest, constant-time by design, 128-bit security level.
  Preferred for most new protocols (TLS 1.3, WireGuard, Signal).
* **P-384 (SECP384R1)** — NIST-approved, 192-bit security level.
  Required in some compliance environments (CNSA, certain government
  standards).
* **Finite-field DH** — classical Diffie-Hellman over a prime group.
  Included for educational comparison; not recommended for new designs
  due to larger key sizes and higher computational cost.
"""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, ec
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _hkdf(shared_secret: bytes, info: bytes, length: int = 32) -> bytes:
    """Run a raw DH/ECDH output through HKDF-SHA256."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None,
        info=info,
    ).derive(shared_secret)


# ---------------------------------------------------------------------------
# X25519 ECDH
# ---------------------------------------------------------------------------

def x25519_keypair() -> tuple[X25519PrivateKey, X25519PublicKey]:
    """Generate an X25519 key pair."""
    sk = X25519PrivateKey.generate()
    return sk, sk.public_key()


def x25519_shared_key(
    private_key: X25519PrivateKey,
    peer_public_key: X25519PublicKey,
    info: bytes = b"x25519-shared-key",
    length: int = 32,
) -> bytes:
    """Derive a symmetric key from an X25519 exchange (HKDF)."""
    raw = private_key.exchange(peer_public_key)
    return _hkdf(raw, info=info, length=length)


# ---------------------------------------------------------------------------
# NIST P-384 ECDH
# ---------------------------------------------------------------------------

def p384_keypair() -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    sk = ec.generate_private_key(ec.SECP384R1())
    return sk, sk.public_key()


def p384_shared_key(
    private_key: ec.EllipticCurvePrivateKey,
    peer_public_key: ec.EllipticCurvePublicKey,
    info: bytes = b"p384-shared-key",
    length: int = 32,
) -> bytes:
    raw = private_key.exchange(ec.ECDH(), peer_public_key)
    return _hkdf(raw, info=info, length=length)


# ---------------------------------------------------------------------------
# Classical (finite-field) Diffie-Hellman  — educational / comparison
# ---------------------------------------------------------------------------

# RFC 3526 group 14 (2048-bit MODP) parameters
DH_KEY_SIZE = 2048


def dh_parameters() -> dh.DHParameters:
    """Generate DH parameters (slow — cache in real systems)."""
    return dh.generate_parameters(generator=2, key_size=DH_KEY_SIZE)


def dh_keypair(
    params: dh.DHParameters,
) -> tuple[dh.DHPrivateKey, dh.DHPublicKey]:
    sk = params.generate_private_key()
    return sk, sk.public_key()


def dh_shared_key(
    private_key: dh.DHPrivateKey,
    peer_public_key: dh.DHPublicKey,
    info: bytes = b"dh-shared-key",
    length: int = 32,
) -> bytes:
    raw = private_key.exchange(peer_public_key)
    return _hkdf(raw, info=info, length=length)
