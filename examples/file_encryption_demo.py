#!/usr/bin/env python3
"""
File encryption demo — hybrid RSA + AES-GCM.

Demonstrates the full lifecycle:
  1. Generate an RSA-4096 key pair for the recipient
  2. Encrypt a file (random DEK, AES-256-GCM, RSA-OAEP key wrapping)
  3. Serialize the encrypted envelope to disk
  4. Deserialize and decrypt, verifying integrity
"""

import tempfile
from pathlib import Path

from cryptopioneer.core.asymmetric import generate_rsa_keypair
from cryptopioneer.protocols.file_encryption import (
    encrypt_file,
    decrypt_file,
    encrypt_file_to_path,
    decrypt_file_from_path,
)


def main() -> None:
    print("=== File Encryption Demo ===\n")

    # Generate recipient key pair
    print("[1] Generating RSA-4096 key pair for recipient...")
    priv_key, pub_key = generate_rsa_keypair(4096)
    print("    Done.\n")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)

        # Create a sample file
        sample = tmp / "confidential_report.txt"
        content = (
            "CONFIDENTIAL — Q4 Security Audit Results\n"
            "=========================================\n"
            "Finding 1: TLS 1.0/1.1 still enabled on staging.\n"
            "Finding 2: JWT secret rotation overdue by 90 days.\n"
            "Finding 3: S3 bucket policy allows public list.\n"
        ).encode()
        sample.write_bytes(content)
        print(f"[2] Original file: {sample.name} ({len(content)} bytes)")

        # Encrypt
        encrypted_path = tmp / "confidential_report.enc"
        print(f"[3] Encrypting -> {encrypted_path.name}")
        encrypt_file_to_path(sample, encrypted_path, pub_key)
        enc_size = encrypted_path.stat().st_size
        print(f"    Encrypted size: {enc_size} bytes "
              f"(overhead: {enc_size - len(content)} bytes)\n")

        # Decrypt
        decrypted_path = tmp / "confidential_report.dec.txt"
        print(f"[4] Decrypting -> {decrypted_path.name}")
        decrypt_file_from_path(encrypted_path, decrypted_path, priv_key)

        recovered = decrypted_path.read_bytes()
        assert recovered == content, "Decrypted content does not match original!"
        print(f"    Integrity verified: {len(recovered)} bytes match original.\n")

    print("Demo complete. Temp files cleaned up.")


if __name__ == "__main__":
    main()
