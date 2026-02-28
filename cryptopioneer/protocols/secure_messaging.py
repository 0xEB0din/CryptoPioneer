"""
Secure messaging protocol — end-to-end encrypted channel PoC.

Models a simplified Signal-like handshake:
  1. Both parties generate ephemeral X25519 key pairs.
  2. They exchange public keys (out-of-band in this PoC).
  3. A shared secret is derived via ECDH + HKDF.
  4. Messages are encrypted with AES-256-GCM using per-message nonces.
  5. Each message includes a monotonic counter as AAD to prevent
     replay and reordering attacks.

Limitations (documented, not production)
-----------------------------------------
* No double-ratchet — the same symmetric key is used for the session.
  A production system would ratchet the key after every message
  (or every N messages) to achieve forward secrecy per-message.
* No key fingerprint verification UX.
* No out-of-order delivery handling (counter is strictly monotonic).
* Transport layer (network I/O) is out of scope; this module operates
  on byte buffers.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

from cryptopioneer.core.key_exchange import x25519_keypair, x25519_shared_key
from cryptopioneer.core.symmetric import aes_gcm_encrypt, aes_gcm_decrypt, AESGCMCiphertext


@dataclass
class Participant:
    """One side of a secure messaging channel."""

    name: str
    _private_key: object = field(init=False, repr=False)
    public_key: object = field(init=False)
    _session_key: Optional[bytes] = field(init=False, default=None, repr=False)
    _send_counter: int = field(init=False, default=0)
    _recv_counter: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        self._private_key, self.public_key = x25519_keypair()

    def derive_session_key(self, peer_public_key: object) -> None:
        """Perform ECDH with the peer and derive a 256-bit session key."""
        self._session_key = x25519_shared_key(
            self._private_key,
            peer_public_key,
            info=b"cryptopioneer-secure-messaging-v1",
        )

    def encrypt_message(self, plaintext: bytes) -> bytes:
        """Encrypt a message and increment the send counter."""
        if self._session_key is None:
            raise RuntimeError("Session key not established — call derive_session_key first")

        # Use the counter as AAD to bind message ordering
        aad = struct.pack("!Q", self._send_counter)
        ct = aes_gcm_encrypt(self._session_key, plaintext, aad=aad)

        # Wire format: [8-byte counter][serialized ciphertext]
        self._send_counter += 1
        return aad + ct.serialize()

    def decrypt_message(self, data: bytes) -> bytes:
        """Decrypt and verify a received message."""
        if self._session_key is None:
            raise RuntimeError("Session key not established — call derive_session_key first")

        aad = data[:8]
        (counter,) = struct.unpack("!Q", aad)

        if counter != self._recv_counter:
            raise ValueError(
                f"Message counter mismatch: expected {self._recv_counter}, got {counter}. "
                "Possible replay or reordering attack."
            )

        ct = AESGCMCiphertext.deserialize(data[8:])
        plaintext = aes_gcm_decrypt(self._session_key, ct, aad=aad)
        self._recv_counter += 1
        return plaintext


def create_secure_channel(
    alice_name: str = "Alice",
    bob_name: str = "Bob",
) -> tuple[Participant, Participant]:
    """
    Set up a bidirectional secure channel between two participants.

    Returns (alice, bob) with session keys already derived.
    """
    alice = Participant(name=alice_name)
    bob = Participant(name=bob_name)

    # Simulate public-key exchange
    alice.derive_session_key(bob.public_key)
    bob.derive_session_key(alice.public_key)

    return alice, bob
