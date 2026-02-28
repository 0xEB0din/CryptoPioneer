#!/usr/bin/env python3
"""
Digital signature demo — sign and verify documents.

Demonstrates both RSA-PSS and ECDSA P-384 signing workflows,
including JSON envelope serialization for transport/storage.
"""

from cryptopioneer.protocols.digital_signatures import (
    create_rsa_signer,
    create_ec_signer,
    verify_document,
    SignedDocument,
)


def main() -> None:
    print("=== Digital Signature Demo ===\n")

    payload = (
        b"Release v2.1.0 artifact checksum:\n"
        b"sha256:a1b2c3d4e5f6...  app-v2.1.0.tar.gz\n"
    )

    # --- RSA-PSS ---
    print("[RSA-PSS-SHA256]")
    rsa_signer = create_rsa_signer("release-bot@company.com", key_size=4096)
    rsa_doc = rsa_signer.sign(payload)
    print(f"  Signer:    {rsa_doc.signer_id}")
    print(f"  Algorithm: {rsa_doc.algorithm.value}")
    print(f"  Signed at: {rsa_doc.signed_at}")
    print(f"  Signature: {rsa_doc.signature[:32].hex()}...")
    print(f"  Valid:     {verify_document(rsa_doc)}")

    # Round-trip through JSON
    json_str = rsa_doc.to_json()
    restored = SignedDocument.from_json(json_str)
    print(f"  JSON round-trip valid: {verify_document(restored)}\n")

    # --- ECDSA ---
    print("[ECDSA-P384-SHA384]")
    ec_signer = create_ec_signer("audit-signer@company.com")
    ec_doc = ec_signer.sign(payload)
    print(f"  Signer:    {ec_doc.signer_id}")
    print(f"  Algorithm: {ec_doc.algorithm.value}")
    print(f"  Signed at: {ec_doc.signed_at}")
    print(f"  Signature: {ec_doc.signature[:32].hex()}...")
    print(f"  Valid:     {verify_document(ec_doc)}")
    print(f"  Sig size:  {len(ec_doc.signature)} bytes "
          f"(vs RSA: {len(rsa_doc.signature)} bytes)\n")

    # --- Tamper detection ---
    print("[Tamper Detection]")
    tampered = SignedDocument(
        payload=b"TAMPERED CONTENT",
        signature=ec_doc.signature,
        public_key_pem=ec_doc.public_key_pem,
        algorithm=ec_doc.algorithm,
        signed_at=ec_doc.signed_at,
        signer_id=ec_doc.signer_id,
    )
    print(f"  Tampered payload valid: {verify_document(tampered)}  (expected: False)\n")

    print("Demo complete.")


if __name__ == "__main__":
    main()
