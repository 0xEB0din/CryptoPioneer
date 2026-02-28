"""
CryptoPioneer CLI — unified entry point for all operations.

Usage:
    cryptopioneer encrypt-file  --in FILE --out FILE --pubkey PEM
    cryptopioneer decrypt-file  --in FILE --out FILE --privkey PEM
    cryptopioneer sign           --in FILE [--algorithm rsa|ec] [--keysize 4096]
    cryptopioneer verify         --envelope JSON
    cryptopioneer hash           --in FILE [--algorithm sha256|sha512|sha3-256|blake2b]
    cryptopioneer keygen         --type rsa|ec|x25519 [--out-dir DIR]
    cryptopioneer benchmark      [--json PATH] [--sizes 1024 65536]
    cryptopioneer demo-messaging
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def _cmd_hash(args: argparse.Namespace) -> None:
    from cryptopioneer.core import hashing

    data = Path(args.input).read_bytes()

    algos = {
        "sha256": hashing.sha256,
        "sha512": hashing.sha512,
        "sha3-256": hashing.sha3_256,
        "blake2b": hashing.blake2b,
    }
    fn = algos.get(args.algorithm)
    if fn is None:
        print(f"Unknown algorithm: {args.algorithm}", file=sys.stderr)
        sys.exit(1)

    digest = fn(data)
    print(f"{args.algorithm}({args.input}) = {digest.hex()}")


def _cmd_keygen(args: argparse.Namespace) -> None:
    from cryptopioneer.core.asymmetric import (
        generate_rsa_keypair,
        generate_ec_keypair,
        serialize_private_key,
        serialize_public_key,
    )
    from cryptopioneer.core.key_exchange import x25519_keypair
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.type == "rsa":
        priv, pub = generate_rsa_keypair(args.keysize)
        priv_pem = serialize_private_key(priv)
        pub_pem = serialize_public_key(pub)
    elif args.type == "ec":
        priv, pub = generate_ec_keypair()
        priv_pem = serialize_private_key(priv)
        pub_pem = serialize_public_key(pub)
    elif args.type == "x25519":
        priv, pub = x25519_keypair()
        priv_pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        pub_pem = pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    else:
        print(f"Unknown key type: {args.type}", file=sys.stderr)
        sys.exit(1)

    priv_path = out_dir / f"{args.type}_private.pem"
    pub_path = out_dir / f"{args.type}_public.pem"
    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)
    print(f"Private key: {priv_path}")
    print(f"Public key:  {pub_path}")


def _cmd_encrypt_file(args: argparse.Namespace) -> None:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptopioneer.protocols.file_encryption import encrypt_file_to_path

    pub_pem = Path(args.pubkey).read_bytes()
    pub_key = load_pem_public_key(pub_pem)
    encrypt_file_to_path(args.input, args.output, pub_key)
    print(f"Encrypted: {args.input} -> {args.output}")


def _cmd_decrypt_file(args: argparse.Namespace) -> None:
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptopioneer.protocols.file_encryption import decrypt_file_from_path

    priv_pem = Path(args.privkey).read_bytes()
    priv_key = load_pem_private_key(priv_pem, password=None)
    decrypt_file_from_path(args.input, args.output, priv_key)
    print(f"Decrypted: {args.input} -> {args.output}")


def _cmd_sign(args: argparse.Namespace) -> None:
    from cryptopioneer.protocols.digital_signatures import (
        create_rsa_signer,
        create_ec_signer,
    )

    payload = Path(args.input).read_bytes()

    if args.algorithm == "rsa":
        signer = create_rsa_signer("cli-signer", key_size=args.keysize)
    else:
        signer = create_ec_signer("cli-signer")

    doc = signer.sign(payload)
    envelope_json = doc.to_json()

    out_path = Path(args.input).with_suffix(".sig.json")
    out_path.write_text(envelope_json)
    print(f"Signature envelope: {out_path}")


def _cmd_verify(args: argparse.Namespace) -> None:
    from cryptopioneer.protocols.digital_signatures import (
        SignedDocument,
        verify_document,
    )

    envelope_json = Path(args.envelope).read_text()
    doc = SignedDocument.from_json(envelope_json)
    valid = verify_document(doc)
    status = "VALID" if valid else "INVALID"
    print(f"Signature: {status}  (signer: {doc.signer_id}, algorithm: {doc.algorithm.value})")
    sys.exit(0 if valid else 1)


def _cmd_demo_messaging(args: argparse.Namespace) -> None:
    from cryptopioneer.protocols.secure_messaging import create_secure_channel

    alice, bob = create_secure_channel()
    print(f"Secure channel established: {alice.name} <-> {bob.name}\n")

    messages = [
        (alice, bob, b"Hey Bob, are we secure?"),
        (bob, alice, b"Absolutely, Alice. AES-256-GCM with X25519 ECDH."),
        (alice, bob, b"Perfect. Sending the launch codes now."),
    ]

    for sender, receiver, plaintext in messages:
        encrypted = sender.encrypt_message(plaintext)
        decrypted = receiver.decrypt_message(encrypted)
        print(f"  {sender.name} -> {receiver.name}: {decrypted.decode()}")
        print(f"    (encrypted size: {len(encrypted)} bytes)\n")

    print("All messages exchanged successfully.")


def _cmd_benchmark(args: argparse.Namespace) -> None:
    from cryptopioneer.benchmarks.runner import run_all

    run_all(payload_sizes=args.sizes, json_path=args.json)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="cryptopioneer",
        description="CryptoPioneer — cryptographic algorithms proof-of-concept",
    )
    sub = parser.add_subparsers(dest="command")

    # hash
    p_hash = sub.add_parser("hash", help="Hash a file")
    p_hash.add_argument("--in", dest="input", required=True)
    p_hash.add_argument("--algorithm", default="sha256",
                        choices=["sha256", "sha512", "sha3-256", "blake2b"])

    # keygen
    p_kg = sub.add_parser("keygen", help="Generate a key pair")
    p_kg.add_argument("--type", required=True, choices=["rsa", "ec", "x25519"])
    p_kg.add_argument("--keysize", type=int, default=4096)
    p_kg.add_argument("--out-dir", default=".")

    # encrypt-file
    p_ef = sub.add_parser("encrypt-file", help="Encrypt a file (hybrid RSA + AES-GCM)")
    p_ef.add_argument("--in", dest="input", required=True)
    p_ef.add_argument("--out", dest="output", required=True)
    p_ef.add_argument("--pubkey", required=True, help="Recipient's RSA public key (PEM)")

    # decrypt-file
    p_df = sub.add_parser("decrypt-file", help="Decrypt a file")
    p_df.add_argument("--in", dest="input", required=True)
    p_df.add_argument("--out", dest="output", required=True)
    p_df.add_argument("--privkey", required=True, help="Recipient's RSA private key (PEM)")

    # sign
    p_sign = sub.add_parser("sign", help="Sign a file")
    p_sign.add_argument("--in", dest="input", required=True)
    p_sign.add_argument("--algorithm", default="rsa", choices=["rsa", "ec"])
    p_sign.add_argument("--keysize", type=int, default=4096)

    # verify
    p_ver = sub.add_parser("verify", help="Verify a signature envelope")
    p_ver.add_argument("--envelope", required=True, help="Path to .sig.json file")

    # demo-messaging
    sub.add_parser("demo-messaging", help="Run the secure messaging demo")

    # benchmark
    p_bench = sub.add_parser("benchmark", help="Run performance benchmarks")
    p_bench.add_argument("--json", metavar="PATH", help="Export results to JSON")
    p_bench.add_argument("--sizes", nargs="+", type=int, default=[1024, 65536, 1048576])

    args = parser.parse_args()

    commands = {
        "hash": _cmd_hash,
        "keygen": _cmd_keygen,
        "encrypt-file": _cmd_encrypt_file,
        "decrypt-file": _cmd_decrypt_file,
        "sign": _cmd_sign,
        "verify": _cmd_verify,
        "demo-messaging": _cmd_demo_messaging,
        "benchmark": _cmd_benchmark,
    }

    handler = commands.get(args.command)
    if handler is None:
        parser.print_help()
        sys.exit(1)

    handler(args)


if __name__ == "__main__":
    main()
