"""Tests for protocol-level implementations."""

import tempfile
from pathlib import Path

import pytest

from cryptopioneer.core.asymmetric import generate_rsa_keypair, generate_ec_keypair
from cryptopioneer.protocols.secure_messaging import (
    Participant,
    create_secure_channel,
)
from cryptopioneer.protocols.file_encryption import (
    encrypt_file,
    decrypt_file,
    EncryptedFile,
    encrypt_file_to_path,
    decrypt_file_from_path,
)
from cryptopioneer.protocols.digital_signatures import (
    sign_document,
    verify_document,
    create_rsa_signer,
    create_ec_signer,
    SignedDocument,
)


class TestSecureMessaging:
    def test_basic_exchange(self):
        alice, bob = create_secure_channel()
        msg = b"Hello Bob"
        encrypted = alice.encrypt_message(msg)
        assert bob.decrypt_message(encrypted) == msg

    def test_bidirectional(self):
        alice, bob = create_secure_channel()
        enc1 = alice.encrypt_message(b"from alice")
        enc2 = bob.encrypt_message(b"from bob")
        assert bob.decrypt_message(enc1) == b"from alice"
        assert alice.decrypt_message(enc2) == b"from bob"

    def test_multiple_messages(self):
        alice, bob = create_secure_channel()
        for i in range(10):
            msg = f"message-{i}".encode()
            enc = alice.encrypt_message(msg)
            assert bob.decrypt_message(enc) == msg

    def test_replay_detection(self):
        alice, bob = create_secure_channel()
        enc = alice.encrypt_message(b"first")
        bob.decrypt_message(enc)
        # Replaying the same message should fail (counter mismatch)
        with pytest.raises(ValueError, match="counter mismatch"):
            bob.decrypt_message(enc)

    def test_out_of_order_detection(self):
        alice, bob = create_secure_channel()
        enc0 = alice.encrypt_message(b"msg-0")
        enc1 = alice.encrypt_message(b"msg-1")
        # Receiving msg-1 before msg-0 should fail
        with pytest.raises(ValueError, match="counter mismatch"):
            bob.decrypt_message(enc1)

    def test_no_session_key_raises(self):
        p = Participant(name="lonely")
        with pytest.raises(RuntimeError, match="Session key not established"):
            p.encrypt_message(b"hello")


class TestFileEncryption:
    def test_roundtrip(self, tmp_path):
        priv, pub = generate_rsa_keypair(2048)
        content = b"Confidential file content"
        src = tmp_path / "test.txt"
        src.write_bytes(content)

        encrypted = encrypt_file(src, pub)
        decrypted = decrypt_file(encrypted, priv)
        assert decrypted == content

    def test_original_filename_preserved(self, tmp_path):
        priv, pub = generate_rsa_keypair(2048)
        src = tmp_path / "report.pdf"
        src.write_bytes(b"PDF content")
        encrypted = encrypt_file(src, pub)
        assert encrypted.original_filename == "report.pdf"

    def test_envelope_serialization(self, tmp_path):
        priv, pub = generate_rsa_keypair(2048)
        src = tmp_path / "data.bin"
        src.write_bytes(b"binary data here")
        encrypted = encrypt_file(src, pub)
        blob = encrypted.serialize()
        restored = EncryptedFile.deserialize(blob)
        assert decrypt_file(restored, priv) == b"binary data here"

    def test_file_to_path_roundtrip(self, tmp_path):
        priv, pub = generate_rsa_keypair(2048)
        src = tmp_path / "input.txt"
        enc_path = tmp_path / "input.enc"
        dec_path = tmp_path / "output.txt"

        content = b"Round-trip through disk"
        src.write_bytes(content)

        encrypt_file_to_path(src, enc_path, pub)
        decrypt_file_from_path(enc_path, dec_path, priv)

        assert dec_path.read_bytes() == content

    def test_wrong_key_fails(self, tmp_path):
        priv1, pub1 = generate_rsa_keypair(2048)
        priv2, _ = generate_rsa_keypair(2048)
        src = tmp_path / "secret.txt"
        src.write_bytes(b"secret")
        encrypted = encrypt_file(src, pub1)
        with pytest.raises(Exception):
            decrypt_file(encrypted, priv2)

    def test_invalid_magic(self):
        with pytest.raises(ValueError, match="Not a CryptoPioneer"):
            EncryptedFile.deserialize(b"XXXX" + b"\x00" * 100)


class TestDigitalSignatures:
    def test_rsa_sign_verify(self):
        priv, _ = generate_rsa_keypair(2048)
        doc = sign_document(b"payload", priv, signer_id="test")
        assert verify_document(doc) is True

    def test_ecdsa_sign_verify(self):
        priv, _ = generate_ec_keypair()
        doc = sign_document(b"payload", priv, signer_id="ec-test")
        assert verify_document(doc) is True

    def test_tamper_detection(self):
        priv, _ = generate_rsa_keypair(2048)
        doc = sign_document(b"original", priv)
        tampered = SignedDocument(
            payload=b"tampered",
            signature=doc.signature,
            public_key_pem=doc.public_key_pem,
            algorithm=doc.algorithm,
            signed_at=doc.signed_at,
            signer_id=doc.signer_id,
        )
        assert verify_document(tampered) is False

    def test_json_roundtrip(self):
        priv, _ = generate_ec_keypair()
        doc = sign_document(b"json test", priv, signer_id="json")
        json_str = doc.to_json()
        restored = SignedDocument.from_json(json_str)
        assert verify_document(restored) is True
        assert restored.signer_id == "json"

    def test_signer_identity_rsa(self):
        signer = create_rsa_signer("rsa-signer", key_size=2048)
        doc = signer.sign(b"identity test")
        assert verify_document(doc) is True
        assert doc.signer_id == "rsa-signer"

    def test_signer_identity_ec(self):
        signer = create_ec_signer("ec-signer")
        doc = signer.sign(b"ec identity")
        assert verify_document(doc) is True
        assert doc.signer_id == "ec-signer"

    def test_timestamp_present(self):
        priv, _ = generate_ec_keypair()
        doc = sign_document(b"timestamped", priv)
        assert doc.signed_at is not None
        assert "T" in doc.signed_at  # ISO-8601 format
