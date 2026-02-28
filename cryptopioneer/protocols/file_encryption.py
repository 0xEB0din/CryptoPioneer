"""
Authenticated file encryption with key wrapping.

Architecture
------------
1. A random 256-bit **data encryption key (DEK)** is generated per file.
2. The file contents are encrypted with AES-256-GCM using the DEK.
3. The DEK is then **wrapped** (encrypted) with the recipient's RSA
   public key using RSA-OAEP, producing a wrapped key blob.
4. The output is a self-contained envelope:
   ``[header][wrapped_dek][aes_gcm_nonce][ciphertext+tag]``

This two-layer scheme (hybrid encryption) is standard practice because:
  - AES-GCM is fast for bulk data; RSA is not.
  - Each file gets a unique DEK, limiting the blast radius of any
    single key compromise.
  - The RSA layer lets you encrypt for multiple recipients by wrapping
    the same DEK under each recipient's public key.

Streaming
---------
This PoC reads the entire file into memory.  For large files a chunked
streaming approach (e.g., 64 KiB segments, each independently
authenticated with a segment counter in the AAD) would be necessary.
See the roadmap in the README.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Union

from cryptography.hazmat.primitives.asymmetric import rsa

from cryptopioneer.core.asymmetric import (
    generate_rsa_keypair,
    rsa_encrypt,
    rsa_decrypt,
)
from cryptopioneer.core.symmetric import (
    aes_gcm_encrypt,
    aes_gcm_decrypt,
    AESGCMCiphertext,
    generate_aes_key,
)


MAGIC = b"CPFE"  # CryptoPioneer File Encryption
VERSION = 1


@dataclass(frozen=True, slots=True)
class EncryptedFile:
    """Self-contained encrypted-file envelope."""

    wrapped_dek: bytes  # RSA-OAEP wrapped DEK
    nonce: bytes
    ciphertext: bytes  # AES-GCM ciphertext + tag
    original_filename: str

    def serialize(self) -> bytes:
        """Pack the envelope into a single byte string."""
        fname_bytes = self.original_filename.encode("utf-8")
        parts = [
            MAGIC,
            struct.pack("!B", VERSION),
            struct.pack("!H", len(fname_bytes)),
            fname_bytes,
            struct.pack("!H", len(self.wrapped_dek)),
            self.wrapped_dek,
            struct.pack("!B", len(self.nonce)),
            self.nonce,
            self.ciphertext,  # remainder of the buffer
        ]
        return b"".join(parts)

    @classmethod
    def deserialize(cls, data: bytes) -> "EncryptedFile":
        offset = 0

        magic = data[offset : offset + 4]
        offset += 4
        if magic != MAGIC:
            raise ValueError("Not a CryptoPioneer encrypted file")

        (version,) = struct.unpack("!B", data[offset : offset + 1])
        offset += 1
        if version != VERSION:
            raise ValueError(f"Unsupported version: {version}")

        (fname_len,) = struct.unpack("!H", data[offset : offset + 2])
        offset += 2
        original_filename = data[offset : offset + fname_len].decode("utf-8")
        offset += fname_len

        (wdek_len,) = struct.unpack("!H", data[offset : offset + 2])
        offset += 2
        wrapped_dek = data[offset : offset + wdek_len]
        offset += wdek_len

        (nonce_len,) = struct.unpack("!B", data[offset : offset + 1])
        offset += 1
        nonce = data[offset : offset + nonce_len]
        offset += nonce_len

        ciphertext = data[offset:]

        return cls(
            wrapped_dek=wrapped_dek,
            nonce=nonce,
            ciphertext=ciphertext,
            original_filename=original_filename,
        )


def encrypt_file(
    input_path: Union[str, Path],
    recipient_public_key: rsa.RSAPublicKey,
) -> EncryptedFile:
    """
    Encrypt a file for a recipient.

    Generates a fresh AES-256 DEK, encrypts the file with AES-GCM,
    and wraps the DEK under the recipient's RSA public key.
    """
    input_path = Path(input_path)
    plaintext = input_path.read_bytes()

    dek = generate_aes_key(256)
    ct = aes_gcm_encrypt(dek, plaintext)
    wrapped_dek = rsa_encrypt(recipient_public_key, dek)

    return EncryptedFile(
        wrapped_dek=wrapped_dek,
        nonce=ct.nonce,
        ciphertext=ct.payload,
        original_filename=input_path.name,
    )


def decrypt_file(
    encrypted: EncryptedFile,
    recipient_private_key: rsa.RSAPrivateKey,
) -> bytes:
    """Decrypt an encrypted-file envelope and return the plaintext."""
    dek = rsa_decrypt(recipient_private_key, encrypted.wrapped_dek)
    ct = AESGCMCiphertext(nonce=encrypted.nonce, payload=encrypted.ciphertext)
    return aes_gcm_decrypt(dek, ct)


def encrypt_file_to_path(
    input_path: Union[str, Path],
    output_path: Union[str, Path],
    recipient_public_key: rsa.RSAPublicKey,
) -> None:
    """Encrypt a file and write the envelope to disk."""
    envelope = encrypt_file(input_path, recipient_public_key)
    Path(output_path).write_bytes(envelope.serialize())


def decrypt_file_from_path(
    input_path: Union[str, Path],
    output_path: Union[str, Path],
    recipient_private_key: rsa.RSAPrivateKey,
) -> None:
    """Read an encrypted envelope from disk and decrypt to a file."""
    data = Path(input_path).read_bytes()
    envelope = EncryptedFile.deserialize(data)
    plaintext = decrypt_file(envelope, recipient_private_key)
    Path(output_path).write_bytes(plaintext)
