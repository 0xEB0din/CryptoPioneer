"""Tests for key exchange protocols."""

from cryptopioneer.core.key_exchange import (
    x25519_keypair,
    x25519_shared_key,
    p384_keypair,
    p384_shared_key,
    dh_parameters,
    dh_keypair,
    dh_shared_key,
)


class TestX25519:
    def test_shared_key_agreement(self):
        """Both parties derive the same shared key."""
        sk_a, pk_a = x25519_keypair()
        sk_b, pk_b = x25519_keypair()
        key_a = x25519_shared_key(sk_a, pk_b)
        key_b = x25519_shared_key(sk_b, pk_a)
        assert key_a == key_b

    def test_key_length(self):
        sk_a, _ = x25519_keypair()
        _, pk_b = x25519_keypair()
        key = x25519_shared_key(sk_a, pk_b)
        assert len(key) == 32

    def test_custom_length(self):
        sk_a, _ = x25519_keypair()
        _, pk_b = x25519_keypair()
        key = x25519_shared_key(sk_a, pk_b, length=64)
        assert len(key) == 64

    def test_different_pairs_different_keys(self):
        sk_a, _ = x25519_keypair()
        _, pk_b = x25519_keypair()
        _, pk_c = x25519_keypair()
        key_ab = x25519_shared_key(sk_a, pk_b)
        key_ac = x25519_shared_key(sk_a, pk_c)
        assert key_ab != key_ac


class TestP384ECDH:
    def test_shared_key_agreement(self):
        sk_a, pk_a = p384_keypair()
        sk_b, pk_b = p384_keypair()
        key_a = p384_shared_key(sk_a, pk_b)
        key_b = p384_shared_key(sk_b, pk_a)
        assert key_a == key_b

    def test_key_length(self):
        sk_a, _ = p384_keypair()
        _, pk_b = p384_keypair()
        assert len(p384_shared_key(sk_a, pk_b)) == 32


class TestClassicalDH:
    def test_shared_key_agreement(self):
        params = dh_parameters()
        sk_a, pk_a = dh_keypair(params)
        sk_b, pk_b = dh_keypair(params)
        key_a = dh_shared_key(sk_a, pk_b)
        key_b = dh_shared_key(sk_b, pk_a)
        assert key_a == key_b
