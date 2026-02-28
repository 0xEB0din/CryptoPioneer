"""
Digital signature workflows for document integrity.

Demonstrates two signing schemes side by side:
  - **RSA-PSS** (4096-bit) — widely deployed, compliance-friendly.
  - **ECDSA** (P-384) — smaller signatures, faster verification.

Each signed document is packaged into a ``SignedDocument`` envelope
that bundles the original payload, the signature, the signer's public
key (PEM), the algorithm identifier, and a UTC timestamp.  This
mirrors the structure of real-world detached signatures (e.g., PGP
clearsign, CMS/PKCS#7) at a simplified level.

Verification is a pure function of the envelope — no external state
is required, which makes it easy to integrate into CI pipelines,
artifact registries, or audit logs.
"""

from __future__ import annotations

import json
import base64
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum, auto
from typing import Optional, Union

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from cryptopioneer.core.asymmetric import (
    generate_rsa_keypair,
    generate_ec_keypair,
    rsa_sign,
    rsa_verify,
    ecdsa_sign,
    ecdsa_verify,
    serialize_public_key,
)


class SignatureAlgorithm(Enum):
    RSA_PSS_SHA256 = "RSA-PSS-SHA256"
    ECDSA_P384_SHA384 = "ECDSA-P384-SHA384"


@dataclass(frozen=True, slots=True)
class SignedDocument:
    """Envelope containing a payload and its cryptographic signature."""

    payload: bytes
    signature: bytes
    public_key_pem: bytes
    algorithm: SignatureAlgorithm
    signed_at: str  # ISO-8601 UTC timestamp
    signer_id: str  # opaque identifier for the signer

    def to_json(self) -> str:
        """Serialize to JSON for storage or transmission."""
        return json.dumps(
            {
                "payload_b64": base64.b64encode(self.payload).decode(),
                "signature_b64": base64.b64encode(self.signature).decode(),
                "public_key_pem": self.public_key_pem.decode(),
                "algorithm": self.algorithm.value,
                "signed_at": self.signed_at,
                "signer_id": self.signer_id,
            },
            indent=2,
        )

    @classmethod
    def from_json(cls, data: str) -> "SignedDocument":
        d = json.loads(data)
        return cls(
            payload=base64.b64decode(d["payload_b64"]),
            signature=base64.b64decode(d["signature_b64"]),
            public_key_pem=d["public_key_pem"].encode(),
            algorithm=SignatureAlgorithm(d["algorithm"]),
            signed_at=d["signed_at"],
            signer_id=d["signer_id"],
        )


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------

def sign_document(
    payload: bytes,
    private_key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey],
    signer_id: str = "default",
    algorithm: Optional[SignatureAlgorithm] = None,
) -> SignedDocument:
    """
    Sign a document payload and return a self-contained envelope.

    If *algorithm* is not specified, it is inferred from the key type.
    """
    if isinstance(private_key, rsa.RSAPrivateKey):
        algo = algorithm or SignatureAlgorithm.RSA_PSS_SHA256
        sig = rsa_sign(private_key, payload)
    elif isinstance(private_key, ec.EllipticCurvePrivateKey):
        algo = algorithm or SignatureAlgorithm.ECDSA_P384_SHA384
        sig = ecdsa_sign(private_key, payload)
    else:
        raise TypeError(f"Unsupported key type: {type(private_key)}")

    pub_pem = serialize_public_key(private_key.public_key())
    now = datetime.now(timezone.utc).isoformat()

    return SignedDocument(
        payload=payload,
        signature=sig,
        public_key_pem=pub_pem,
        algorithm=algo,
        signed_at=now,
        signer_id=signer_id,
    )


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

def verify_document(doc: SignedDocument) -> bool:
    """
    Verify a SignedDocument envelope.

    Loads the embedded public key and checks the signature against
    the payload.  Returns True if valid, False otherwise.
    """
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    pub_key = load_pem_public_key(doc.public_key_pem)

    if doc.algorithm == SignatureAlgorithm.RSA_PSS_SHA256:
        return rsa_verify(pub_key, doc.payload, doc.signature)
    elif doc.algorithm == SignatureAlgorithm.ECDSA_P384_SHA384:
        return ecdsa_verify(pub_key, doc.payload, doc.signature)
    else:
        raise ValueError(f"Unknown algorithm: {doc.algorithm}")


# ---------------------------------------------------------------------------
# Convenience: generate a signer identity (keypair + id)
# ---------------------------------------------------------------------------

@dataclass
class SignerIdentity:
    """Bundles a keypair with a human-readable identifier."""

    signer_id: str
    private_key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey]
    public_key: Union[rsa.RSAPublicKey, ec.EllipticCurvePublicKey]
    algorithm: SignatureAlgorithm

    def sign(self, payload: bytes) -> SignedDocument:
        return sign_document(payload, self.private_key, self.signer_id, self.algorithm)


def create_rsa_signer(signer_id: str, key_size: int = 4096) -> SignerIdentity:
    priv, pub = generate_rsa_keypair(key_size)
    return SignerIdentity(signer_id, priv, pub, SignatureAlgorithm.RSA_PSS_SHA256)


def create_ec_signer(signer_id: str) -> SignerIdentity:
    priv, pub = generate_ec_keypair()
    return SignerIdentity(signer_id, priv, pub, SignatureAlgorithm.ECDSA_P384_SHA384)
