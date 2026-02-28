# CryptoPioneer

A modular cryptographic toolkit implementing symmetric/asymmetric encryption, hashing, digital signatures, and protocol-level constructions — built as an applied-cryptography reference with performance benchmarking and security analysis.

> **Scope.** This is a proof-of-concept for studying and comparing cryptographic primitives in real-world scenarios: end-to-end encrypted messaging, hybrid file encryption, and document signing workflows.  It is **not** a drop-in replacement for production libraries like `libsodium` or `tink` — see [Limitations & Threat Model](#limitations--threat-model) for details.

---

## Table of Contents

- [Architecture](#architecture)
- [Algorithms Covered](#algorithms-covered)
- [Getting Started](#getting-started)
- [Usage](#usage)
  - [CLI](#cli)
  - [Library API](#library-api)
  - [Examples](#examples)
- [Performance Benchmarks](#performance-benchmarks)
- [Security Analysis](#security-analysis)
- [Limitations & Threat Model](#limitations--threat-model)
- [Design Tradeoffs](#design-tradeoffs)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

---

## Architecture

```
cryptopioneer/
├── core/                     # Primitive-level building blocks
│   ├── symmetric.py          # AES-GCM, AES-CBC, AES-CTR, ChaCha20-Poly1305
│   ├── asymmetric.py         # RSA-OAEP, RSA-PSS, ECDSA (P-384)
│   ├── hashing.py            # SHA-2, SHA-3, BLAKE2b, HMAC, HKDF, PBKDF2
│   └── key_exchange.py       # X25519, NIST P-384 ECDH, classical DH
├── protocols/                # Real-world protocol constructions
│   ├── secure_messaging.py   # E2E encrypted channel (Signal-like handshake)
│   ├── file_encryption.py    # Hybrid RSA + AES-GCM file encryption
│   └── digital_signatures.py # Document signing with JSON envelopes
├── benchmarks/
│   └── runner.py             # Throughput / latency benchmarking suite
├── cli.py                    # Unified CLI entry point
tests/                        # 85 tests — primitives, protocols, edge cases
examples/                     # Runnable demo scripts
```

**Design principles:**

| Principle | How it's applied |
|---|---|
| **Separation of concerns** | Core primitives know nothing about protocols; protocols compose primitives |
| **Secure defaults** | GCM/Poly1305 preferred over unauthenticated modes; random IVs per operation; OAEP over PKCS#1 v1.5 |
| **No rolled crypto** | All primitives delegate to `pyca/cryptography` and `PyNaCl` — no custom ciphers |
| **Explicit over implicit** | Ciphertext containers (`AESGCMCiphertext`, `EncryptedFile`, `SignedDocument`) carry all metadata needed for decryption/verification |
| **Fail-secure** | Authentication failures raise exceptions — never return partial plaintext |

---

## Algorithms Covered

### Symmetric Encryption

| Algorithm | Mode | Auth | Key Sizes | Notes |
|---|---|---|---|---|
| AES | GCM | AEAD | 128, 192, 256 | Recommended default — authenticated encryption with associated data |
| AES | CBC | None | 128, 192, 256 | Legacy/interop only — requires separate HMAC for integrity |
| AES | CTR | None | 128, 192, 256 | Streaming mode — no built-in authentication |
| ChaCha20 | Poly1305 | AEAD | 256 | Constant-time, no AES-NI dependency — preferred on ARM/mobile |

### Asymmetric Encryption & Signatures

| Algorithm | Operation | Details |
|---|---|---|
| RSA-OAEP | Encryption | SHA-256 + MGF1 — PKCS#1 v1.5 intentionally excluded |
| RSA-PSS | Signing | Probabilistic padding, MAX_LENGTH salt — stronger than PKCS#1 v1.5 sigs |
| ECDSA | Signing | P-384 / SHA-384 default, P-256 supported |

### Hash Functions & KDFs

| Algorithm | Output | Use Case |
|---|---|---|
| SHA-256 / SHA-512 | 256 / 512 bit | Universal — TLS, X.509, JWS, compliance (FIPS 140-2) |
| SHA3-256 / SHA3-512 | 256 / 512 bit | Structural hedge vs SHA-2 (sponge vs Merkle-Damgard) |
| BLAKE2b | Variable (up to 512 bit) | Fastest on modern CPUs — used in Argon2, WireGuard |
| HMAC-SHA256 | 256 bit | Message authentication with constant-time verification |
| HKDF | Variable | Key derivation from high-entropy input (ECDH output) |
| PBKDF2-SHA256 | Variable | Password-based KDF — 600K iterations (OWASP 2024) |

### Key Exchange

| Protocol | Security Level | Notes |
|---|---|---|
| X25519 | 128-bit | Fastest, constant-time by design — TLS 1.3, WireGuard, Signal |
| NIST P-384 ECDH | 192-bit | CNSA/government compliance environments |
| Finite-field DH | 112-bit (2048) | Educational comparison — not recommended for new designs |

---

## Getting Started

### Requirements

- Python 3.10+
- `cryptography >= 42.0`
- `pynacl >= 1.5.0`

### Installation

```bash
# Clone
git clone https://github.com/0xEB0din/CryptoPioneer.git
cd CryptoPioneer

# Install (editable)
pip install -e .

# Install with dev/test tooling
pip install -e ".[dev]"

# Install with benchmark extras (matplotlib, tabulate)
pip install -e ".[bench]"
```

### Quick Smoke Test

```bash
make test
```

---

## Usage

### CLI

The `cryptopioneer` CLI provides a unified interface for all operations:

```bash
# Generate an RSA-4096 key pair
cryptopioneer keygen --type rsa --keysize 4096 --out-dir ./keys

# Generate an EC P-384 key pair
cryptopioneer keygen --type ec --out-dir ./keys

# Hash a file
cryptopioneer hash --in document.pdf --algorithm sha256

# Encrypt a file (hybrid RSA + AES-GCM)
cryptopioneer encrypt-file --in report.pdf --out report.enc --pubkey ./keys/rsa_public.pem

# Decrypt
cryptopioneer decrypt-file --in report.enc --out report.dec.pdf --privkey ./keys/rsa_private.pem

# Sign a file
cryptopioneer sign --in release.tar.gz --algorithm ec

# Verify a signature envelope
cryptopioneer verify --envelope release.tar.gz.sig.json

# Run the secure messaging demo
cryptopioneer demo-messaging

# Run benchmarks
cryptopioneer benchmark --sizes 1024 65536 1048576
cryptopioneer benchmark --json results.json
```

### Library API

```python
from cryptopioneer.core.symmetric import aes_gcm_encrypt, aes_gcm_decrypt, generate_aes_key
from cryptopioneer.core.asymmetric import generate_rsa_keypair, rsa_sign, rsa_verify
from cryptopioneer.core.key_exchange import x25519_keypair, x25519_shared_key

# Symmetric encryption
key = generate_aes_key(256)
ct = aes_gcm_encrypt(key, b"sensitive data", aad=b"context")
plaintext = aes_gcm_decrypt(key, ct, aad=b"context")

# Key exchange → shared secret → encryption
sk_a, pk_a = x25519_keypair()
sk_b, pk_b = x25519_keypair()
shared = x25519_shared_key(sk_a, pk_b)  # both sides derive the same key

# Digital signatures
priv, pub = generate_rsa_keypair(4096)
sig = rsa_sign(priv, b"release artifact hash")
assert rsa_verify(pub, b"release artifact hash", sig)
```

### Examples

Runnable demo scripts in `examples/`:

```bash
python examples/secure_chat_demo.py        # E2E encrypted messaging
python examples/file_encryption_demo.py    # Hybrid file encryption
python examples/digital_signature_demo.py  # RSA-PSS + ECDSA signing
```

---

## Performance Benchmarks

Run `cryptopioneer benchmark` to generate numbers for your hardware. Typical results on an x86-64 machine with AES-NI:

| Operation | 1 KB | 64 KB | 1 MB |
|---|---|---|---|
| AES-256-GCM encrypt | ~200K ops/s | ~35K ops/s | ~3K ops/s |
| ChaCha20-Poly1305 encrypt | ~180K ops/s | ~30K ops/s | ~2.5K ops/s |
| SHA-256 | ~300K ops/s | ~50K ops/s | ~4K ops/s |
| BLAKE2b-512 | ~350K ops/s | ~55K ops/s | ~4.5K ops/s |
| RSA-2048 sign | ~1.2K ops/s | — | — |
| ECDSA P-384 sign | ~3K ops/s | — | — |
| X25519 key exchange | ~15K ops/s | — | — |

> Numbers vary with hardware. AES-GCM benefits significantly from AES-NI; ChaCha20 outperforms AES on hardware without AES-NI (e.g., older ARM). Use `--json` to export for comparative analysis.

---

## Security Analysis

### What this project does correctly

- **AEAD by default.** AES-GCM and ChaCha20-Poly1305 are the recommended (and default) ciphers. Unauthenticated modes (CBC, CTR) are available for educational/interop purposes but are clearly documented as unsafe for standalone use.
- **No ECB mode.** ECB is intentionally excluded — it leaks plaintext structure.
- **RSA-OAEP over PKCS#1 v1.5.** PKCS#1 v1.5 encryption padding is excluded because of its susceptibility to Bleichenbacher-style chosen-ciphertext attacks (CVE-2023-0286 et al.).
- **RSA-PSS over PKCS#1 v1.5 signatures.** PSS is probabilistic and provides a tighter security reduction.
- **Random IVs/nonces per operation.** Generated via `os.urandom()` (backed by the OS CSPRNG).
- **HKDF for DH outputs.** Raw ECDH shared secrets are never used directly — they're always passed through HKDF (NIST SP 800-56C).
- **PBKDF2 iteration count.** Set to 600,000 per OWASP 2024 guidelines for SHA-256.
- **Constant-time HMAC verification.** Uses `hmac.compare_digest()` to prevent timing side channels.
- **Key size enforcement.** RSA < 2048 bits is rejected. AES keys are validated before use.
- **Authentication-failure semantics.** Decryption with a wrong key or tampered ciphertext raises an exception — no partial plaintext is ever returned.

### Known attack surfaces (by design — this is a PoC)

| Surface | Mitigation Status | Notes |
|---|---|---|
| IV/nonce reuse | Mitigated (random per call) | A counter-based nonce scheme would be needed for >2^48 messages under the same key |
| Side-channel timing | Partially mitigated | HMAC verification is constant-time; bulk crypto delegates to OpenSSL which is hardened, but Python-level branching is not audited |
| Memory zeroization | Not implemented | Python's GC does not guarantee timely zeroization of key material in memory |
| Key management | Out of scope | Keys are ephemeral in demos; a real system needs HSM integration or a KMS |
| Quantum resistance | Not addressed | RSA and ECC are vulnerable to Shor's algorithm; post-quantum algorithms (ML-KEM, ML-DSA) are out of scope for v0.1 |

---

## Limitations & Threat Model

This project is a **proof-of-concept** and **learning tool**, not a production security library. The following limitations are intentional and documented:

### Cryptographic Limitations

1. **No forward secrecy per message.** The secure-messaging protocol uses a static session key derived from a single ECDH exchange. A production system (Signal, Matrix) would use a double-ratchet to rotate keys after every message, ensuring that compromise of a future key doesn't expose past messages.

2. **No post-quantum algorithms.** All asymmetric primitives (RSA, ECDSA, X25519) are vulnerable to a sufficiently powerful quantum computer running Shor's algorithm. NIST's post-quantum standards (ML-KEM / Kyber, ML-DSA / Dilithium) are not yet integrated.

3. **No streaming file encryption.** Files are read entirely into memory before encryption. For large files (>100 MB), a chunked streaming approach with per-segment authentication (similar to age or Tink's streaming AEAD) would be required.

4. **No certificate chain / PKI.** Digital signatures embed a raw public key, not a certificate. There is no chain-of-trust validation, no revocation checking, and no root-of-trust anchor.

### Operational Limitations

5. **No key storage / HSM integration.** Private keys exist only in memory during execution. A production deployment would integrate with a Hardware Security Module (HSM), AWS KMS, HashiCorp Vault, or similar.

6. **No audit logging.** Cryptographic operations are not logged. A production system should emit tamper-evident audit logs for every key use, sign, and decrypt event.

7. **No key rotation.** There's no mechanism for scheduled key rotation, key versioning, or graceful rollover.

8. **No transport layer.** The secure messaging protocol operates on byte buffers. Integrating with a real transport (TLS, WebSocket, QUIC) is out of scope.

### Language / Runtime Limitations

9. **Python GC does not zeroize memory.** Sensitive key material may remain in memory after the Python object is garbage-collected. Languages like Rust (with `zeroize` crate) or C (with `explicit_bzero`) handle this better.

10. **GIL-bound performance.** Python's Global Interpreter Lock means benchmarks reflect single-threaded throughput. The underlying OpenSSL calls release the GIL, but Python-level orchestration is serialized.

---

## Design Tradeoffs

| Decision | Alternative Considered | Rationale |
|---|---|---|
| `pyca/cryptography` as the backend | PyCryptodome, libsodium (via PyNaCl) | `pyca/cryptography` is the most widely audited Python crypto library, backed by OpenSSL. PyNaCl is used alongside for NaCl primitives. |
| RSA-4096 default key size | RSA-2048, RSA-3072 | Conservative choice for a PoC. 2048 is the current minimum; 4096 provides margin. Key generation is slow but happens infrequently. |
| P-384 over P-256 for ECDSA | P-256 (secp256r1), Ed25519 | P-384 provides 192-bit security vs 128-bit for P-256. Ed25519 would be preferable for new designs but P-384 is chosen for NIST/CNSA compliance demonstration. |
| PBKDF2 over Argon2 | Argon2id | Argon2 is the superior password KDF (memory-hard), but PBKDF2 is included because it's universally available and FIPS-approved. Argon2 is on the roadmap. |
| JSON envelopes for signatures | ASN.1 / DER, PKCS#7/CMS | JSON is human-readable and easy to inspect — appropriate for a PoC. Production systems would use standardized binary formats. |
| Flat module structure | Plugin/registry architecture | A plugin system adds complexity without benefit at this scale. The flat structure is easy to navigate and extend. |

---

## Roadmap

Planned improvements and features for future versions:

### v0.2 — Protocol Hardening
- [ ] **Double-ratchet key management** for per-message forward secrecy in the messaging protocol
- [ ] **Streaming AEAD** for large-file encryption (chunked, per-segment authentication)
- [ ] **Multi-recipient file encryption** (wrap DEK under multiple public keys)
- [ ] **Ed25519 / Ed448 signatures** as a modern alternative to ECDSA

### v0.3 — Post-Quantum & Compliance
- [ ] **ML-KEM (Kyber) key encapsulation** for post-quantum key exchange
- [ ] **ML-DSA (Dilithium) signatures** for post-quantum document signing
- [ ] **Hybrid key exchange** (X25519 + ML-KEM) for transitional security
- [ ] **FIPS mode flag** — restrict to FIPS 140-2 approved algorithms only

### v0.4 — Operations & Integration
- [ ] **Argon2id** password hashing (memory-hard KDF)
- [ ] **Key rotation framework** with versioned key envelopes
- [ ] **Audit event emitter** (structured JSON logs for every crypto operation)
- [ ] **HSM/KMS adapter interface** (pluggable backends for key storage)
- [ ] **TLS client/server PoC** demonstrating the full protocol stack

### v0.5 — Advanced Analysis
- [ ] **Side-channel analysis toolkit** (timing measurement harness)
- [ ] **Entropy quality tests** for RNG output (NIST SP 800-22)
- [ ] **Formal protocol verification** with ProVerif or Tamarin models
- [ ] **Comparative benchmark dashboard** (CI-generated, cross-platform)

### Stretch Goals
- [ ] **Threshold signatures** (t-of-n signing without key reconstruction)
- [ ] **Homomorphic encryption PoC** (Paillier or BFV for computation on encrypted data)
- [ ] **Zero-knowledge proof demo** (Schnorr protocol or zk-SNARK integration)
- [ ] **Secure multi-party computation** (Shamir secret sharing + MPC)
- [ ] **WebAssembly build** for browser-based crypto demos

---

## Project Structure

```
.
├── cryptopioneer/
│   ├── __init__.py
│   ├── cli.py                    # CLI entry point
│   ├── core/
│   │   ├── symmetric.py          # AES-GCM, AES-CBC, AES-CTR, ChaCha20-Poly1305
│   │   ├── asymmetric.py         # RSA-OAEP, RSA-PSS, ECDSA
│   │   ├── hashing.py            # SHA-2, SHA-3, BLAKE2b, HMAC, HKDF, PBKDF2
│   │   └── key_exchange.py       # X25519, P-384 ECDH, classical DH
│   ├── protocols/
│   │   ├── secure_messaging.py   # E2E encrypted messaging channel
│   │   ├── file_encryption.py    # Hybrid RSA + AES-GCM file encryption
│   │   └── digital_signatures.py # Document signing envelopes
│   └── benchmarks/
│       └── runner.py             # Performance measurement suite
├── tests/                        # 85 unit tests
│   ├── test_symmetric.py
│   ├── test_asymmetric.py
│   ├── test_hashing.py
│   ├── test_key_exchange.py
│   └── test_protocols.py
├── examples/                     # Runnable demos
│   ├── secure_chat_demo.py
│   ├── file_encryption_demo.py
│   └── digital_signature_demo.py
├── pyproject.toml
├── Makefile
└── LICENSE
```

---

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/ml-kem-support`)
3. Run the test suite (`make test`)
4. Run the linter (`make lint`)
5. Submit a PR with a clear description of the change and its security implications

All crypto-related PRs should include:
- A rationale for algorithm/parameter choices
- Test cases covering both happy path and failure modes (wrong key, tampered data)
- A note on any new attack surfaces introduced

---

## License

MIT — see [LICENSE](LICENSE).
