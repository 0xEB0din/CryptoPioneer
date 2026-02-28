"""Tests for symmetric encryption primitives."""

import os
import pytest

from cryptopioneer.core.symmetric import (
    aes_gcm_encrypt,
    aes_gcm_decrypt,
    aes_cbc_encrypt,
    aes_cbc_decrypt,
    aes_ctr_encrypt,
    aes_ctr_decrypt,
    chacha20_encrypt,
    chacha20_decrypt,
    generate_aes_key,
    AESGCMCiphertext,
    AESCBCCiphertext,
    AESCTRCiphertext,
    ChaCha20Ciphertext,
)


class TestAESGCM:
    def test_encrypt_decrypt_roundtrip(self):
        key = generate_aes_key(256)
        plaintext = b"Hello, World!"
        ct = aes_gcm_encrypt(key, plaintext)
        assert aes_gcm_decrypt(key, ct) == plaintext

    def test_different_nonce_each_call(self):
        key = generate_aes_key(256)
        ct1 = aes_gcm_encrypt(key, b"same plaintext")
        ct2 = aes_gcm_encrypt(key, b"same plaintext")
        assert ct1.nonce != ct2.nonce

    def test_aad_binds_to_ciphertext(self):
        key = generate_aes_key(256)
        ct = aes_gcm_encrypt(key, b"data", aad=b"context-1")
        # Decrypting with wrong AAD must fail
        with pytest.raises(Exception):
            aes_gcm_decrypt(key, ct, aad=b"context-2")

    def test_tampered_ciphertext_fails(self):
        key = generate_aes_key(256)
        ct = aes_gcm_encrypt(key, b"sensitive")
        tampered = AESGCMCiphertext(nonce=ct.nonce, payload=ct.payload[:-1] + b"\x00")
        with pytest.raises(Exception):
            aes_gcm_decrypt(key, tampered)

    def test_wrong_key_fails(self):
        key1 = generate_aes_key(256)
        key2 = generate_aes_key(256)
        ct = aes_gcm_encrypt(key1, b"data")
        with pytest.raises(Exception):
            aes_gcm_decrypt(key2, ct)

    def test_serialize_roundtrip(self):
        key = generate_aes_key(256)
        ct = aes_gcm_encrypt(key, b"roundtrip test")
        serialized = ct.serialize()
        restored = AESGCMCiphertext.deserialize(serialized)
        assert aes_gcm_decrypt(key, restored) == b"roundtrip test"

    def test_all_key_sizes(self):
        for bits in (128, 192, 256):
            key = generate_aes_key(bits)
            ct = aes_gcm_encrypt(key, b"test")
            assert aes_gcm_decrypt(key, ct) == b"test"

    def test_invalid_key_size(self):
        with pytest.raises(ValueError):
            aes_gcm_encrypt(b"short", b"data")

    def test_empty_plaintext(self):
        key = generate_aes_key(256)
        ct = aes_gcm_encrypt(key, b"")
        assert aes_gcm_decrypt(key, ct) == b""

    def test_large_payload(self):
        key = generate_aes_key(256)
        plaintext = os.urandom(1024 * 1024)
        ct = aes_gcm_encrypt(key, plaintext)
        assert aes_gcm_decrypt(key, ct) == plaintext


class TestAESCBC:
    def test_roundtrip(self):
        key = generate_aes_key(256)
        plaintext = b"CBC mode test with padding"
        ct = aes_cbc_encrypt(key, plaintext)
        assert aes_cbc_decrypt(key, ct) == plaintext

    def test_serialize_roundtrip(self):
        key = generate_aes_key(256)
        ct = aes_cbc_encrypt(key, b"serialize me")
        restored = AESCBCCiphertext.deserialize(ct.serialize())
        assert aes_cbc_decrypt(key, restored) == b"serialize me"

    def test_block_aligned_plaintext(self):
        key = generate_aes_key(256)
        plaintext = b"A" * 16  # exactly one block
        ct = aes_cbc_encrypt(key, plaintext)
        assert aes_cbc_decrypt(key, ct) == plaintext


class TestAESCTR:
    def test_roundtrip(self):
        key = generate_aes_key(256)
        plaintext = b"CTR streaming mode"
        ct = aes_ctr_encrypt(key, plaintext)
        assert aes_ctr_decrypt(key, ct) == plaintext

    def test_serialize_roundtrip(self):
        key = generate_aes_key(256)
        ct = aes_ctr_encrypt(key, b"ctr serialize")
        restored = AESCTRCiphertext.deserialize(ct.serialize())
        assert aes_ctr_decrypt(key, restored) == b"ctr serialize"


class TestChaCha20Poly1305:
    def test_roundtrip(self):
        key = os.urandom(32)
        plaintext = b"ChaCha20-Poly1305 is fun"
        ct = chacha20_encrypt(key, plaintext)
        assert chacha20_decrypt(key, ct) == plaintext

    def test_aad(self):
        key = os.urandom(32)
        ct = chacha20_encrypt(key, b"data", aad=b"header")
        assert chacha20_decrypt(key, ct, aad=b"header") == b"data"
        with pytest.raises(Exception):
            chacha20_decrypt(key, ct, aad=b"wrong-header")

    def test_invalid_key_size(self):
        with pytest.raises(ValueError):
            chacha20_encrypt(b"too-short", b"data")

    def test_serialize_roundtrip(self):
        key = os.urandom(32)
        ct = chacha20_encrypt(key, b"chacha serialize")
        restored = ChaCha20Ciphertext.deserialize(ct.serialize())
        assert chacha20_decrypt(key, restored) == b"chacha serialize"


class TestKeyGeneration:
    def test_valid_sizes(self):
        for bits in (128, 192, 256):
            key = generate_aes_key(bits)
            assert len(key) == bits // 8

    def test_invalid_size(self):
        with pytest.raises(ValueError):
            generate_aes_key(64)

    def test_keys_are_unique(self):
        k1 = generate_aes_key(256)
        k2 = generate_aes_key(256)
        assert k1 != k2
