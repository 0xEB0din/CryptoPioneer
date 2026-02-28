"""
Benchmark runner for cryptographic operations.

Measures throughput (MB/s) and latency (ms/op) for each primitive
across multiple payload sizes.  Results are printed as a table and
can optionally be exported to JSON for further analysis.

Usage:
    python -m cryptopioneer.benchmarks.runner [--json results.json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import dataclass, asdict
from typing import Callable, Optional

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
)
from cryptopioneer.core.asymmetric import (
    generate_rsa_keypair,
    generate_ec_keypair,
    rsa_encrypt,
    rsa_decrypt,
    rsa_sign,
    rsa_verify,
    ecdsa_sign,
    ecdsa_verify,
)
from cryptopioneer.core.hashing import sha256, sha512, sha3_256, blake2b
from cryptopioneer.core.key_exchange import (
    x25519_keypair,
    x25519_shared_key,
    p384_keypair,
    p384_shared_key,
)


@dataclass
class BenchmarkResult:
    name: str
    payload_bytes: int
    iterations: int
    total_seconds: float
    ops_per_second: float
    throughput_mbps: float
    latency_ms: float


def _run_bench(
    name: str,
    fn: Callable[[], None],
    payload_size: int,
    min_duration: float = 1.0,
) -> BenchmarkResult:
    """Run *fn* repeatedly for at least *min_duration* seconds."""
    iterations = 0
    start = time.perf_counter()
    while True:
        fn()
        iterations += 1
        elapsed = time.perf_counter() - start
        if elapsed >= min_duration and iterations >= 10:
            break

    ops = iterations / elapsed
    throughput = (payload_size * iterations) / elapsed / (1024 * 1024) if payload_size else 0
    latency = (elapsed / iterations) * 1000

    return BenchmarkResult(
        name=name,
        payload_bytes=payload_size,
        iterations=iterations,
        total_seconds=round(elapsed, 4),
        ops_per_second=round(ops, 2),
        throughput_mbps=round(throughput, 2),
        latency_ms=round(latency, 4),
    )


# ---------------------------------------------------------------------------
# Benchmark definitions
# ---------------------------------------------------------------------------

def _symmetric_benchmarks(payload: bytes, key_256: bytes, key_128: bytes) -> list[BenchmarkResult]:
    results = []

    # AES-GCM-256
    results.append(_run_bench(
        "AES-256-GCM encrypt",
        lambda: aes_gcm_encrypt(key_256, payload),
        len(payload),
    ))
    ct_gcm = aes_gcm_encrypt(key_256, payload)
    results.append(_run_bench(
        "AES-256-GCM decrypt",
        lambda: aes_gcm_decrypt(key_256, ct_gcm),
        len(payload),
    ))

    # AES-CBC-256
    results.append(_run_bench(
        "AES-256-CBC encrypt",
        lambda: aes_cbc_encrypt(key_256, payload),
        len(payload),
    ))
    ct_cbc = aes_cbc_encrypt(key_256, payload)
    results.append(_run_bench(
        "AES-256-CBC decrypt",
        lambda: aes_cbc_decrypt(key_256, ct_cbc),
        len(payload),
    ))

    # AES-CTR-256
    results.append(_run_bench(
        "AES-256-CTR encrypt",
        lambda: aes_ctr_encrypt(key_256, payload),
        len(payload),
    ))
    ct_ctr = aes_ctr_encrypt(key_256, payload)
    results.append(_run_bench(
        "AES-256-CTR decrypt",
        lambda: aes_ctr_decrypt(key_256, ct_ctr),
        len(payload),
    ))

    # ChaCha20-Poly1305
    results.append(_run_bench(
        "ChaCha20-Poly1305 encrypt",
        lambda: chacha20_encrypt(key_256, payload),
        len(payload),
    ))
    ct_chacha = chacha20_encrypt(key_256, payload)
    results.append(_run_bench(
        "ChaCha20-Poly1305 decrypt",
        lambda: chacha20_decrypt(key_256, ct_chacha),
        len(payload),
    ))

    return results


def _hash_benchmarks(payload: bytes) -> list[BenchmarkResult]:
    return [
        _run_bench("SHA-256", lambda: sha256(payload), len(payload)),
        _run_bench("SHA-512", lambda: sha512(payload), len(payload)),
        _run_bench("SHA3-256", lambda: sha3_256(payload), len(payload)),
        _run_bench("BLAKE2b-512", lambda: blake2b(payload), len(payload)),
    ]


def _asymmetric_benchmarks() -> list[BenchmarkResult]:
    results = []

    # RSA key generation
    results.append(_run_bench("RSA-2048 keygen", lambda: generate_rsa_keypair(2048), 0, 2.0))
    results.append(_run_bench("RSA-4096 keygen", lambda: generate_rsa_keypair(4096), 0, 2.0))

    # RSA encrypt/decrypt (small payload due to size limit)
    rsa_priv, rsa_pub = generate_rsa_keypair(2048)
    small = os.urandom(190)  # fits RSA-2048 OAEP
    results.append(_run_bench("RSA-2048 OAEP encrypt", lambda: rsa_encrypt(rsa_pub, small), len(small)))
    ct = rsa_encrypt(rsa_pub, small)
    results.append(_run_bench("RSA-2048 OAEP decrypt", lambda: rsa_decrypt(rsa_priv, ct), len(small)))

    # RSA sign/verify
    msg = os.urandom(256)
    results.append(_run_bench("RSA-2048 PSS sign", lambda: rsa_sign(rsa_priv, msg), len(msg)))
    sig = rsa_sign(rsa_priv, msg)
    results.append(_run_bench("RSA-2048 PSS verify", lambda: rsa_verify(rsa_pub, msg, sig), len(msg)))

    # ECDSA sign/verify
    ec_priv, ec_pub = generate_ec_keypair()
    results.append(_run_bench("ECDSA P-384 sign", lambda: ecdsa_sign(ec_priv, msg), len(msg)))
    ec_sig = ecdsa_sign(ec_priv, msg)
    results.append(_run_bench("ECDSA P-384 verify", lambda: ecdsa_verify(ec_pub, msg, ec_sig), len(msg)))

    # ECC keygen
    results.append(_run_bench("EC P-384 keygen", lambda: generate_ec_keypair(), 0))

    return results


def _kex_benchmarks() -> list[BenchmarkResult]:
    results = []

    # X25519
    sk_a, pk_a = x25519_keypair()
    _, pk_b = x25519_keypair()
    results.append(_run_bench(
        "X25519 key exchange",
        lambda: x25519_shared_key(sk_a, pk_b),
        0,
    ))

    # P-384 ECDH
    sk_p, pk_p = p384_keypair()
    _, pk_q = p384_keypair()
    results.append(_run_bench(
        "P-384 ECDH key exchange",
        lambda: p384_shared_key(sk_p, pk_q),
        0,
    ))

    return results


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def _format_table(results: list[BenchmarkResult]) -> str:
    """Format results as an ASCII table."""
    header = f"{'Operation':<30} {'Payload':<10} {'ops/s':>10} {'MB/s':>10} {'Latency':>12}"
    sep = "-" * len(header)
    lines = [sep, header, sep]
    for r in results:
        payload_str = _human_bytes(r.payload_bytes) if r.payload_bytes else "n/a"
        lines.append(
            f"{r.name:<30} {payload_str:<10} {r.ops_per_second:>10.1f} "
            f"{r.throughput_mbps:>10.2f} {r.latency_ms:>10.4f} ms"
        )
    lines.append(sep)
    return "\n".join(lines)


def _human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n}{unit}"
        n //= 1024
    return f"{n}GB"


def run_all(payload_sizes: Optional[list[int]] = None, json_path: Optional[str] = None) -> None:
    if payload_sizes is None:
        payload_sizes = [1024, 1024 * 64, 1024 * 1024]

    all_results: list[BenchmarkResult] = []

    for size in payload_sizes:
        payload = os.urandom(size)
        key_256 = generate_aes_key(256)
        key_128 = generate_aes_key(128)

        print(f"\n=== Symmetric ciphers  (payload: {_human_bytes(size)}) ===")
        sym = _symmetric_benchmarks(payload, key_256, key_128)
        print(_format_table(sym))
        all_results.extend(sym)

        print(f"\n=== Hash functions  (payload: {_human_bytes(size)}) ===")
        h = _hash_benchmarks(payload)
        print(_format_table(h))
        all_results.extend(h)

    print("\n=== Asymmetric operations ===")
    asym = _asymmetric_benchmarks()
    print(_format_table(asym))
    all_results.extend(asym)

    print("\n=== Key exchange ===")
    kex = _kex_benchmarks()
    print(_format_table(kex))
    all_results.extend(kex)

    if json_path:
        with open(json_path, "w") as f:
            json.dump([asdict(r) for r in all_results], f, indent=2)
        print(f"\nResults written to {json_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="CryptoPioneer benchmark suite")
    parser.add_argument("--json", metavar="PATH", help="Export results to JSON")
    parser.add_argument(
        "--sizes",
        metavar="BYTES",
        nargs="+",
        type=int,
        default=[1024, 65536, 1048576],
        help="Payload sizes to test (default: 1KB 64KB 1MB)",
    )
    args = parser.parse_args()
    run_all(payload_sizes=args.sizes, json_path=args.json)


if __name__ == "__main__":
    main()
