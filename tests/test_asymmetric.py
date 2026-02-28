"""Tests for asymmetric (RSA, ECC) primitives."""

import pytest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from cryptopioneer.core.asymmetric import (
    generate_rsa_keypair,
    generate_ec_keypair,
    rsa_encrypt,
    rsa_decrypt,
    rsa_sign,
    rsa_verify,
    ecdsa_sign,
    ecdsa_verify,
    serialize_private_key,
    serialize_public_key,
)


class TestRSAEncryption:
    def test_roundtrip(self):
        priv, pub = generate_rsa_keypair(2048)
        plaintext = b"RSA-OAEP test"
        ct = rsa_encrypt(pub, plaintext)
        assert rsa_decrypt(priv, ct) == plaintext

    def test_wrong_key_fails(self):
        priv1, pub1 = generate_rsa_keypair(2048)
        priv2, _ = generate_rsa_keypair(2048)
        ct = rsa_encrypt(pub1, b"secret")
        with pytest.raises(Exception):
            rsa_decrypt(priv2, ct)

    def test_min_key_size_enforced(self):
        with pytest.raises(ValueError):
            generate_rsa_keypair(1024)

    def test_4096_bit_key(self):
        priv, pub = generate_rsa_keypair(4096)
        ct = rsa_encrypt(pub, b"4096-bit RSA")
        assert rsa_decrypt(priv, ct) == b"4096-bit RSA"


class TestRSASignature:
    def test_sign_verify(self):
        priv, pub = generate_rsa_keypair(2048)
        msg = b"Sign this message"
        sig = rsa_sign(priv, msg)
        assert rsa_verify(pub, msg, sig) is True

    def test_tampered_message(self):
        priv, pub = generate_rsa_keypair(2048)
        sig = rsa_sign(priv, b"original")
        assert rsa_verify(pub, b"tampered", sig) is False

    def test_tampered_signature(self):
        priv, pub = generate_rsa_keypair(2048)
        msg = b"test"
        sig = rsa_sign(priv, msg)
        bad_sig = sig[:-1] + bytes([sig[-1] ^ 0xFF])
        assert rsa_verify(pub, msg, bad_sig) is False

    def test_wrong_key(self):
        priv, _ = generate_rsa_keypair(2048)
        _, pub2 = generate_rsa_keypair(2048)
        sig = rsa_sign(priv, b"data")
        assert rsa_verify(pub2, b"data", sig) is False


class TestECDSA:
    def test_sign_verify(self):
        priv, pub = generate_ec_keypair()
        msg = b"ECDSA test"
        sig = ecdsa_sign(priv, msg)
        assert ecdsa_verify(pub, msg, sig) is True

    def test_tampered_message(self):
        priv, pub = generate_ec_keypair()
        sig = ecdsa_sign(priv, b"original")
        assert ecdsa_verify(pub, b"tampered", sig) is False

    def test_wrong_key(self):
        priv, _ = generate_ec_keypair()
        _, pub2 = generate_ec_keypair()
        sig = ecdsa_sign(priv, b"data")
        assert ecdsa_verify(pub2, b"data", sig) is False

    def test_custom_curve(self):
        priv, pub = generate_ec_keypair(ec.SECP256R1())
        sig = ecdsa_sign(priv, b"P-256", hashes.SHA256())
        assert ecdsa_verify(pub, b"P-256", sig, hashes.SHA256()) is True


class TestKeySerialization:
    def test_rsa_private_key_pem(self):
        priv, _ = generate_rsa_keypair(2048)
        pem = serialize_private_key(priv)
        assert pem.startswith(b"-----BEGIN PRIVATE KEY-----")

    def test_rsa_private_key_encrypted(self):
        priv, _ = generate_rsa_keypair(2048)
        pem = serialize_private_key(priv, password=b"strongpassword")
        assert b"ENCRYPTED" in pem

    def test_rsa_public_key_pem(self):
        _, pub = generate_rsa_keypair(2048)
        pem = serialize_public_key(pub)
        assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")

    def test_ec_key_serialization(self):
        priv, pub = generate_ec_keypair()
        priv_pem = serialize_private_key(priv)
        pub_pem = serialize_public_key(pub)
        assert b"PRIVATE KEY" in priv_pem
        assert b"PUBLIC KEY" in pub_pem
