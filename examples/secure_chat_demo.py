#!/usr/bin/env python3
"""
Secure chat demo — bidirectional end-to-end encrypted messaging.

This script demonstrates a complete secure-channel lifecycle:
  1. Key pair generation for both parties
  2. Public key exchange (simulated)
  3. Session key derivation via X25519 ECDH
  4. Message encryption / decryption with AES-256-GCM
  5. Replay-attack detection via monotonic counters
"""

from cryptopioneer.protocols.secure_messaging import create_secure_channel


def main() -> None:
    alice, bob = create_secure_channel("Alice", "Bob")
    print("=== Secure Chat Demo ===\n")
    print(f"Channel: {alice.name} <-> {bob.name}")
    print("Cipher:  X25519 ECDH + AES-256-GCM")
    print("AAD:     monotonic message counter\n")

    conversation = [
        (alice, bob, "Hello Bob, this channel is end-to-end encrypted."),
        (bob, alice, "Confirmed. No intermediary can read these messages."),
        (alice, bob, "Sending the quarterly security audit report now."),
        (bob, alice, "Received. I'll review and sign it with ECDSA P-384."),
    ]

    for sender, receiver, text in conversation:
        encrypted = sender.encrypt_message(text.encode())
        decrypted = receiver.decrypt_message(encrypted)
        print(f"  [{sender.name}] {decrypted.decode()}")
        print(f"           wire size: {len(encrypted)} bytes | "
              f"plaintext: {len(text)} bytes\n")

    # Demonstrate replay detection
    print("--- Replay attack simulation ---")
    msg = alice.encrypt_message(b"This is message #4")
    try:
        # Try decrypting the same message twice (counter won't match)
        bob.decrypt_message(msg)
        bob.decrypt_message(msg)  # should fail
    except ValueError as e:
        print(f"  Replay blocked: {e}\n")

    print("Demo complete.")


if __name__ == "__main__":
    main()
