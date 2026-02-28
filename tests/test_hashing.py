"""Tests for hash functions and key derivation."""

import os
import pytest

from cryptopioneer.core.hashing import (
    sha256,
    sha384,
    sha512,
    sha3_256,
    sha3_512,
    blake2b,
    hmac_sign,
    hmac_verify,
    hkdf_derive,
    pbkdf2_derive,
)


class TestHashFunctions:
    """Verify output lengths and determinism."""

    def test_sha256_length(self):
        assert len(sha256(b"test")) == 32

    def test_sha384_length(self):
        assert len(sha384(b"test")) == 48

    def test_sha512_length(self):
        assert len(sha512(b"test")) == 64

    def test_sha3_256_length(self):
        assert len(sha3_256(b"test")) == 32

    def test_sha3_512_length(self):
        assert len(sha3_512(b"test")) == 64

    def test_blake2b_default_length(self):
        assert len(blake2b(b"test")) == 64

    def test_blake2b_custom_length(self):
        assert len(blake2b(b"test", digest_size=32)) == 32

    def test_blake2b_various_sizes(self):
        for size in (16, 20, 32, 48, 64):
            assert len(blake2b(b"test", digest_size=size)) == size

    def test_deterministic(self):
        data = b"deterministic"
        assert sha256(data) == sha256(data)
        assert sha3_256(data) == sha3_256(data)
        assert blake2b(data) == blake2b(data)

    def test_different_inputs_different_hashes(self):
        assert sha256(b"a") != sha256(b"b")

    def test_empty_input(self):
        # Should not raise
        sha256(b"")
        sha3_256(b"")
        blake2b(b"")


class TestHMAC:
    def test_sign_verify(self):
        key = os.urandom(32)
        data = b"authenticate me"
        tag = hmac_sign(key, data)
        assert hmac_verify(key, data, tag) is True

    def test_wrong_key(self):
        k1 = os.urandom(32)
        k2 = os.urandom(32)
        tag = hmac_sign(k1, b"data")
        assert hmac_verify(k2, b"data", tag) is False

    def test_tampered_data(self):
        key = os.urandom(32)
        tag = hmac_sign(key, b"original")
        assert hmac_verify(key, b"tampered", tag) is False

    def test_tampered_tag(self):
        key = os.urandom(32)
        tag = hmac_sign(key, b"data")
        bad_tag = tag[:-1] + bytes([tag[-1] ^ 0xFF])
        assert hmac_verify(key, b"data", bad_tag) is False


class TestHKDF:
    def test_output_length(self):
        ikm = os.urandom(32)
        assert len(hkdf_derive(ikm, length=32)) == 32
        assert len(hkdf_derive(ikm, length=64)) == 64

    def test_different_info_different_keys(self):
        ikm = os.urandom(32)
        k1 = hkdf_derive(ikm, info=b"purpose-a")
        k2 = hkdf_derive(ikm, info=b"purpose-b")
        assert k1 != k2

    def test_deterministic_with_same_salt(self):
        ikm = os.urandom(32)
        salt = os.urandom(16)
        k1 = hkdf_derive(ikm, salt=salt, info=b"test")
        k2 = hkdf_derive(ikm, salt=salt, info=b"test")
        assert k1 == k2


class TestPBKDF2:
    def test_derive(self):
        key = pbkdf2_derive(b"password", salt=os.urandom(16))
        assert len(key) == 32

    def test_different_salt_different_key(self):
        k1 = pbkdf2_derive(b"password", salt=b"salt-a")
        k2 = pbkdf2_derive(b"password", salt=b"salt-b")
        assert k1 != k2

    def test_different_password_different_key(self):
        salt = os.urandom(16)
        k1 = pbkdf2_derive(b"pass1", salt=salt)
        k2 = pbkdf2_derive(b"pass2", salt=salt)
        assert k1 != k2
