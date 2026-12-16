#!/usr/bin/env python3
# Copyright (c) 2026 VectorGuard Labs (Pavon Dunbar)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of PyHSM. For commercial licensing (use in proprietary
# products or services without AGPL obligations), contact:
# pavon@vectorguardlabs.com
"""CLI interface for the PyHSM."""

from __future__ import annotations

import argparse
import contextlib
import getpass
import glob
import json
import os
import sys
import base64
from typing import Optional

from hsm import PyHSM
from hsm.shamir import split_secret, reconstruct_secret, zeroize
from hsm.pqc_provider import ALL_PQC_IDENTIFIERS

# Maximum bytes read from stdin in a single CLI operation.
# Set to 64 MB + 1 so that payloads exceeding the limit are detected
# here at the CLI boundary before being passed to core.py's guard,
# preventing unbounded memory allocation from a large stdin pipe.
_MAX_STDIN_BYTES = 64 * 1024 * 1024 + 1


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def pqc_provider_stdout_guard():
    """Keep third-party PQC provider banners off CLI stdout.

    liboqs-python writes an import banner directly to stdout. PQC commands
    produce JSON or binary data on stdout, so redirect file descriptor 1 to
    stderr while the provider is imported and used. This guard is CLI-only
    and must never be used by library callers.
    """
    sys.stdout.flush()
    saved_stdout_fd = os.dup(1)
    try:
        os.dup2(2, 1)
        yield
    finally:
        sys.stdout.flush()
        os.dup2(saved_stdout_fd, 1)
        os.close(saved_stdout_fd)


def get_hsm(args) -> PyHSM:
    """Obtain a PyHSM instance using the safest available password source.

    Password source priority (highest to lowest security):
      1. --password-file  <path>   File with 0o600 permissions owned by this user.
                                   Recommended for production and automated deployments.
      2. Interactive getpass()     Prompts on the terminal. Safe for human operators.
      3. PYHSM_MASTER_PASSWORD     Environment variable. Requires PYHSM_ALLOW_ENV_PASSWORD=1
                                   to acknowledge the security risk. Prints a loud warning.
                                   Do NOT use in production — env vars are visible in
                                   /proc/<pid>/environ and process listings.

    License token source priority:
      1. --license-file  <path>    File containing the JWT token string.
      2. PYHSM_LICENSE_TOKEN       Environment variable (cleared immediately after read).
      3. Neither                   AGPL mode — open source terms apply.
    """
    password_file: Optional[str] = getattr(args, "password_file", None)
    license_file: Optional[str] = getattr(args, "license_file", None)

    # --- Resolve license token ---
    license_token: Optional[str] = None
    if not license_file:
        env_token = os.environ.pop("PYHSM_LICENSE_TOKEN", None)
        if env_token:
            license_token = env_token.strip()

    # --- Shared kwargs for PyHSM construction ---
    hsm_kwargs: dict = {
        "session_timeout_s": 0,
        "license_file": license_file,
        "license_token": license_token,
    }

    if password_file:
        is_new = not os.path.exists(args.store)
        hsm = PyHSM(storage_path=args.store, password_file=password_file, **hsm_kwargs)
        if is_new:
            print(f"Created new keystore: {args.store}", file=sys.stderr)
        return hsm

    env_password = os.environ.get("PYHSM_MASTER_PASSWORD")
    if env_password:
        os.environ.pop("PYHSM_MASTER_PASSWORD", None)

        allow_env = os.environ.get("PYHSM_ALLOW_ENV_PASSWORD", "0") == "1"
        if not allow_env:
            print(
                "ERROR: PYHSM_MASTER_PASSWORD is set but PYHSM_ALLOW_ENV_PASSWORD=1 "
                "is not set.\n"
                "\n"
                "Using an environment variable for the master password is a security risk:\n"
                "  - It is visible in /proc/<pid>/environ to other processes on the host.\n"
                "  - It appears in shell history when set inline (e.g. PASS=x cmd).\n"
                "  - It may be captured in CI/CD logs.\n"
                "\n"
                "Recommended alternatives (in order of preference):\n"
                "  1. --password-file /path/to/file   (chmod 600, owned by this user)\n"
                "  2. Interactive password prompt      (default when no source given)\n"
                "\n"
                "To acknowledge this risk and proceed anyway (e.g. in automated tests):\n"
                "  export PYHSM_ALLOW_ENV_PASSWORD=1",
                file=sys.stderr,
            )
            sys.exit(1)

        print(
            "WARNING: PYHSM_MASTER_PASSWORD is set. PYHSM_ALLOW_ENV_PASSWORD=1 "
            "acknowledged.\n"
            "The variable has been cleared from the process environment.\n"
            "Do NOT use this method in production — use --password-file instead.",
            file=sys.stderr,
        )
        password = env_password
    else:
        password = getpass.getpass("Master password: ")

    is_new = not os.path.exists(args.store)
    hsm = PyHSM(storage_path=args.store, master_password=password, **hsm_kwargs)
    if is_new:
        print(f"Created new keystore: {args.store}", file=sys.stderr)
    return hsm


# ---------------------------------------------------------------------------
# Sub-commands
# ---------------------------------------------------------------------------

def cmd_generate(args) -> None:
    policy: dict = {}
    if args.no_encrypt:
        policy["allow_encrypt"] = False
    if args.no_decrypt:
        policy["allow_decrypt"] = False
    if args.max_operations:
        policy["max_operations"] = args.max_operations
    if args.expires_at:
        policy["expires_at"] = args.expires_at

    if args.type.startswith("pqc-"):
        with pqc_provider_stdout_guard():
            hsm = get_hsm(args)
            hsm.generate_key(args.key_id, args.type, policy=policy or None)
            hsm.close_session()
    else:
        hsm = get_hsm(args)
        hsm.generate_key(args.key_id, args.type, policy=policy or None)
        hsm.close_session()
    print(f"Generated {args.type} key: {args.key_id}")


def cmd_list(args) -> None:
    hsm = get_hsm(args)
    keys = hsm.list_keys()
    if not keys:
        print("No keys stored.")
        hsm.close_session()
        return
    for k in keys:
        print(
            f"  {k['key_id']:30s}  {k['key_type']:10s}  "
            f"v{k['current_version']}  {k['created_at']}"
        )
    hsm.close_session()


def cmd_rotate(args) -> None:
    hsm = get_hsm(args)
    new_ver = hsm.rotate_key(args.key_id)
    print(f"Rotated key '{args.key_id}' to version {new_ver}")
    hsm.close_session()


def cmd_delete(args) -> None:
    if not args.yes:
        confirm = input(f"Destroy key '{args.key_id}'? This cannot be undone. [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            print("Aborted.", file=sys.stderr)
            sys.exit(1)
    hsm = get_hsm(args)
    hsm.destroy_key(args.key_id)
    print(f"Destroyed key: {args.key_id}")
    hsm.close_session()


def cmd_encrypt(args) -> None:
    hsm = get_hsm(args)
    data = args.data or sys.stdin.buffer.read(_MAX_STDIN_BYTES).decode("utf-8", errors="surrogateescape")
    ct = hsm.encrypt(args.key_id, data)
    print(ct)
    hsm.close_session()


def cmd_decrypt(args) -> None:
    hsm = get_hsm(args)
    data = args.data or sys.stdin.buffer.read(_MAX_STDIN_BYTES).decode("utf-8", errors="surrogateescape").strip()
    pt = hsm.decrypt(args.key_id, data)
    sys.stdout.buffer.write(pt)
    hsm.close_session()


def cmd_sign(args) -> None:
    hsm = get_hsm(args)
    data = args.data or sys.stdin.buffer.read(_MAX_STDIN_BYTES).decode("utf-8", errors="surrogateescape")
    sig = hsm.sign(args.key_id, data)
    print(sig)
    hsm.close_session()


def cmd_verify(args) -> None:
    hsm = get_hsm(args)
    valid = hsm.verify(args.key_id, args.message, args.signature)
    print("VALID" if valid else "INVALID")
    hsm.close_session()
    sys.exit(0 if valid else 1)


def cmd_pubkey(args) -> None:
    hsm = get_hsm(args)
    print(hsm.get_public_key(args.key_id))
    hsm.close_session()


def cmd_pqc_pubkey(args) -> None:
    with pqc_provider_stdout_guard():
        hsm = get_hsm(args)
        public_key = hsm.get_pqc_public_key(args.key_id)
        hsm.close_session()
    print(base64.b64encode(public_key).decode("ascii"))


def cmd_pqc_encapsulate(args) -> None:
    with pqc_provider_stdout_guard():
        hsm = get_hsm(args)
        result = hsm.pqc_encapsulate(args.key_id)
        hsm.close_session()
    print(json.dumps({
        "kem": result["kem"],
        "kem_ciphertext": base64.b64encode(result["kem_ciphertext"]).decode("ascii"),
        "shared_secret": base64.b64encode(result["shared_secret"]).decode("ascii"),
    }))


def cmd_pqc_decapsulate(args) -> None:
    with pqc_provider_stdout_guard():
        hsm = get_hsm(args)
        ciphertext = base64.b64decode(args.ciphertext)
        shared_secret = hsm.pqc_decapsulate(args.key_id, ciphertext)
        hsm.close_session()
    print(base64.b64encode(shared_secret).decode("ascii"))


def cmd_pqc_sign(args) -> None:
    with pqc_provider_stdout_guard():
        hsm = get_hsm(args)
        data = args.data or sys.stdin.buffer.read(_MAX_STDIN_BYTES).decode("utf-8", errors="surrogateescape")
        sig = hsm.pqc_sign(args.key_id, data)
        hsm.close_session()
    print(sig)


def cmd_pqc_verify(args) -> None:
    with pqc_provider_stdout_guard():
        hsm = get_hsm(args)
        valid = hsm.pqc_verify(args.key_id, args.message, args.signature)
        hsm.close_session()
    print("VALID" if valid else "INVALID")
    sys.exit(0 if valid else 1)


def cmd_pqc_encrypt(args) -> None:
    with pqc_provider_stdout_guard():
        hsm = get_hsm(args)
        data = args.data or sys.stdin.buffer.read(_MAX_STDIN_BYTES).decode("utf-8", errors="surrogateescape")
        envelope = hsm.pqc_encrypt(args.key_id, data)
        hsm.close_session()
    print(json.dumps(envelope))


def cmd_pqc_decrypt(args) -> None:
    with pqc_provider_stdout_guard():
        hsm = get_hsm(args)
        raw = args.data or sys.stdin.buffer.read(_MAX_STDIN_BYTES).decode("utf-8", errors="surrogateescape")
        envelope = json.loads(raw)
        plaintext = hsm.pqc_decrypt(args.key_id, envelope)
        hsm.close_session()
    sys.stdout.buffer.write(plaintext)


def cmd_split(args) -> None:
    secret_hex = args.secret or sys.stdin.read().strip()
    secret = bytes.fromhex(secret_hex)
    shares = split_secret(secret, args.threshold, args.shares)
    for s in shares:
        print(json.dumps(s))


def cmd_reconstruct(args) -> None:
    if args.share:
        shares = [json.loads(s) for s in args.share]
    else:
        shares = [json.loads(line) for line in sys.stdin if line.strip()]
    secret = reconstruct_secret(shares)
    try:
        print(secret.hex())
    finally:
        zeroize(secret)


def cmd_stores(args) -> None:
    """List keystore (.enc) files in the current directory or a specified path."""
    search_dir = args.directory or "."
    search_dir = os.path.abspath(search_dir)

    if not os.path.isdir(search_dir):
        print(f"Error: '{search_dir}' is not a directory.", file=sys.stderr)
        sys.exit(1)

    pattern = os.path.join(search_dir, "*.enc")
    keystores = sorted(glob.glob(pattern))

    if not keystores:
        print(f"No keystores (*.enc) found in: {search_dir}")
        return

    print(f"Keystores in {search_dir}:\n")
    for ks in keystores:
        filename = os.path.basename(ks)
        size = os.path.getsize(ks)
        if size < 1024:
            size_str = f"{size} B"
        elif size < 1024 * 1024:
            size_str = f"{size / 1024:.1f} KB"
        else:
            size_str = f"{size / (1024 * 1024):.1f} MB"
        print(f"  {filename:40s}  {size_str}")


def cmd_metrics(args) -> None:
    hsm = get_hsm(args)
    if args.prometheus:
        print(hsm.get_prometheus_metrics())
    else:
        import pprint
        pprint.pprint(hsm.get_metrics())
    hsm.close_session()


def cmd_license(args) -> None:
    """Display the active license status for this PyHSM instance."""
    hsm = get_hsm(args)
    info = hsm.get_license_info()
    import datetime
    if info.tier.value == "agpl":
        print("License type : AGPL-3.0 (open source)")
        print("Commercial   : No")
        print("Note         : A commercial license is required for proprietary")
        print("               products or SaaS deployments without AGPL obligations.")
        print("Contact      : pavon@vectorguardlabs.com")
    else:
        exp = datetime.datetime.fromtimestamp(
            info.expires_at, tz=datetime.timezone.utc
        ).isoformat()
        now = datetime.datetime.now(tz=datetime.timezone.utc).timestamp()
        days_left = max(0, int((info.expires_at - now) / 86400))
        print(f"License type : Commercial")
        print(f"Tier         : {info.tier.value.capitalize()}")
        print(f"Licensee     : {info.licensee}")
        print(f"Expires      : {exp}  ({days_left} days remaining)")
        print(f"Max keys     : {info.max_keys if info.max_keys > 0 else 'unlimited'}")
        print(f"Max seats    : {info.max_seats if info.max_seats > 0 else 'unlimited'}")
        print(f"Token ID     : {info.token_id}")
    hsm.close_session()


def cmd_eth_sign(args) -> None:
    """
    Sign an Ethereum message or transaction with a secp256k1 key.

    Modes
    -----
    --personal   : EIP-191 personal_sign (MetaMask-compatible).
                   The message string is prefixed and Keccak-256 hashed.
    --tx         : EIP-1559 transaction signing.
                   --tx-file must point to a JSON file with transaction fields.
    --digest     : Sign a raw 32-byte hex digest directly (advanced use).

    Output
    ------
    Prints a JSON object with:
      "address"   : EIP-55 checksummed Ethereum address of the signer
      "signature" : 65-byte Ethereum signature hex (r||s||v), no 0x prefix
      "v"         : recovery identifier (27 or 28)
    """
    from hsm.ethereum import (
        eip191_personal_sign_hash,
        eip1559_transaction_hash,
        der_to_eth_sig,
    )

    hsm = get_hsm(args)

    # Determine message hash based on mode
    if args.personal:
        message = args.personal
        msg_hash = eip191_personal_sign_hash(message)
    elif args.tx_file:
        with open(args.tx_file) as f:
            tx = json.load(f)
        msg_hash = eip1559_transaction_hash(tx)
    elif args.digest:
        digest_hex = args.digest.lstrip("0x")
        if len(digest_hex) != 64:
            print("Error: --digest must be exactly 32 bytes (64 hex chars)", file=sys.stderr)
            hsm.close_session()
            sys.exit(1)
        msg_hash = bytes.fromhex(digest_hex)
    else:
        print("Error: one of --personal, --tx-file, or --digest is required", file=sys.stderr)
        hsm.close_session()
        sys.exit(1)

    # Sign the 32-byte digest directly (no extra hashing)
    der_hex = hsm.sign_digest(args.key_id, msg_hash)
    pub_pem = hsm.get_public_key(args.key_id)
    address = hsm.eth_address(args.key_id)

    # Convert DER → Ethereum 65-byte (r||s||v)
    eth_sig = der_to_eth_sig(der_hex, msg_hash, pub_pem)
    v = eth_sig[-2:]  # last byte as hex
    v_int = int(v, 16)

    result = {
        "address": address,
        "signature": "0x" + eth_sig,
        "v": v_int,
        "r": "0x" + eth_sig[:64],
        "s": "0x" + eth_sig[64:128],
    }
    print(json.dumps(result, indent=2))
    hsm.close_session()


def cmd_eth_address(args) -> None:
    """Print the Ethereum address for a secp256k1 key."""
    hsm = get_hsm(args)
    address = hsm.eth_address(args.key_id)
    print(address)
    hsm.close_session()


def cmd_audit(args) -> None:
    hsm = get_hsm(args)
    audit = hsm.get_audit_log()

    if args.verify:
        bad_seq = audit.verify()
        if bad_seq == -1:
            print("Audit log integrity: OK")
        else:
            print(f"Audit log CORRUPTED at sequence {bad_seq}", file=sys.stderr)
            sys.exit(1)
    else:
        entries = audit.export_jsonl(
            operation=args.operation,
            key_id=args.key_id,
            since=args.since,
            until=args.until,
        )
        if args.raw:
            for e in entries:
                print(json.dumps(e))
        else:
            for e in entries:
                print(json.dumps(e, indent=2))
    hsm.close_session()


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(prog="vectorguard-pyhsm", description="PyHSM CLI")
    parser.add_argument("--store", default="keystore.enc", help="Keystore file path")
    parser.add_argument(
        "--password-file",
        metavar="PATH",
        default=None,
        help=(
            "Path to a file containing the master password (recommended for "
            "production). The file must be owned by the current user and have "
            "permissions 0o600 (no group or world read). "
            "Safer than PYHSM_MASTER_PASSWORD env var."
        ),
    )
    parser.add_argument(
        "--license-file",
        metavar="PATH",
        default=None,
        help=(
            "Path to a file containing your PyHSM commercial license token (JWT). "
            "If omitted, PYHSM_LICENSE_TOKEN env var is checked. "
            "If neither is provided, the instance runs under AGPL-3.0 terms."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # Shared parent parser for global options — allows --store and --password-file
    # to appear before OR after the subcommand.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--store", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    common.add_argument("--password-file", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    common.add_argument("--license-file", default=argparse.SUPPRESS, help=argparse.SUPPRESS)

    # generate
    gen = sub.add_parser("generate", parents=[common], help="Generate a new key")
    gen.add_argument("key_id")
    gen.add_argument("--type", default="aes-256",
                     choices=["aes-128", "aes-256", "rsa-2048", "rsa-4096",
                              "ec-p256", "ec-p384", "ec-p521", "ec-secp256k1", "ed25519",
                              *ALL_PQC_IDENTIFIERS])
    gen.add_argument("--no-encrypt", action="store_true", help="Deny encrypt operations")
    gen.add_argument("--no-decrypt", action="store_true", help="Deny decrypt operations")
    gen.add_argument("--max-operations", type=int, help="Max total operations on this key")
    gen.add_argument("--expires-at", help="ISO-8601 expiry timestamp")
    gen.set_defaults(func=cmd_generate)

    # list
    ls = sub.add_parser("list", parents=[common], help="List stored keys")
    ls.set_defaults(func=cmd_list)

    # stores
    stores = sub.add_parser("stores", help="List keystore files (*.enc) in a directory")
    stores.add_argument("directory", nargs="?", default=None,
                        help="Directory to search (default: current directory)")
    stores.set_defaults(func=cmd_stores)

    # rotate
    rot = sub.add_parser("rotate", parents=[common], help="Rotate an AES key to a new version")
    rot.add_argument("key_id")
    rot.set_defaults(func=cmd_rotate)

    # delete
    rm = sub.add_parser("delete", parents=[common], help="Destroy a key")
    rm.add_argument("key_id")
    rm.add_argument("--yes", "-y", action="store_true", help="Skip confirmation prompt")
    rm.set_defaults(func=cmd_delete)

    # encrypt
    enc = sub.add_parser("encrypt", parents=[common], help="Encrypt data with an AES key")
    enc.add_argument("key_id")
    enc.add_argument("--data", "-d", help="Data to encrypt (or pipe via stdin)")
    enc.set_defaults(func=cmd_encrypt)

    # decrypt
    dec = sub.add_parser("decrypt", parents=[common], help="Decrypt data with an AES key")
    dec.add_argument("key_id")
    dec.add_argument("--data", "-d", help="Hex ciphertext (or pipe via stdin)")
    dec.set_defaults(func=cmd_decrypt)

    # sign
    sgn = sub.add_parser("sign", parents=[common], help="Sign data with an asymmetric key")
    sgn.add_argument("key_id")
    sgn.add_argument("--data", "-d", help="Data to sign (or pipe via stdin)")
    sgn.set_defaults(func=cmd_sign)

    # verify
    ver = sub.add_parser("verify", parents=[common], help="Verify a signature")
    ver.add_argument("key_id")
    ver.add_argument("message")
    ver.add_argument("signature")
    ver.set_defaults(func=cmd_verify)

    # pubkey
    pub = sub.add_parser("pubkey", parents=[common], help="Export public key (PEM)")
    pub.add_argument("key_id")
    pub.set_defaults(func=cmd_pubkey)

    # pqc-pubkey
    pqpub = sub.add_parser(
        "pqc-pubkey", parents=[common],
        help="Export a PQC public key as base64",
    )
    pqpub.add_argument("key_id")
    pqpub.set_defaults(func=cmd_pqc_pubkey)

    # pqc-encapsulate
    pqenc = sub.add_parser(
        "pqc-encapsulate", parents=[common],
        help="Encapsulate a shared secret to an ML-KEM key",
    )
    pqenc.add_argument("key_id")
    pqenc.set_defaults(func=cmd_pqc_encapsulate)

    # pqc-decapsulate
    pqdec = sub.add_parser(
        "pqc-decapsulate", parents=[common],
        help="Decapsulate a shared secret using an ML-KEM key",
    )
    pqdec.add_argument("key_id")
    pqdec.add_argument("--ciphertext", required=True,
                       help="Base64 ML-KEM ciphertext from pqc-encapsulate")
    pqdec.set_defaults(func=cmd_pqc_decapsulate)

    # pqc-sign
    pqsign = sub.add_parser(
        "pqc-sign", parents=[common],
        help="Sign data with an ML-DSA or SLH-DSA key",
    )
    pqsign.add_argument("key_id")
    pqsign.add_argument("--data", "-d", help="Data to sign (or pipe via stdin)")
    pqsign.set_defaults(func=cmd_pqc_sign)

    # pqc-verify
    pqverify = sub.add_parser(
        "pqc-verify", parents=[common],
        help="Verify an ML-DSA or SLH-DSA signature",
    )
    pqverify.add_argument("key_id")
    pqverify.add_argument("message")
    pqverify.add_argument("signature")
    pqverify.set_defaults(func=cmd_pqc_verify)

    # pqc-encrypt
    pqencrypt = sub.add_parser(
        "pqc-encrypt", parents=[common],
        help="Encrypt using ML-KEM + HKDF-SHA256 + AES-256-GCM",
    )
    pqencrypt.add_argument("key_id")
    pqencrypt.add_argument("--data", "-d", help="Data to encrypt (or pipe via stdin)")
    pqencrypt.set_defaults(func=cmd_pqc_encrypt)

    # pqc-decrypt
    pqdecrypt = sub.add_parser(
        "pqc-decrypt", parents=[common],
        help="Decrypt a pqc-encrypt JSON envelope",
    )
    pqdecrypt.add_argument("key_id")
    pqdecrypt.add_argument("--data", "-d", help="JSON envelope (or pipe via stdin)")
    pqdecrypt.set_defaults(func=cmd_pqc_decrypt)

    # split
    sp = sub.add_parser("split", parents=[common], help="Split a hex secret into Shamir shares")
    sp.add_argument("--threshold", "-k", type=int, required=True)
    sp.add_argument("--shares", "-n", type=int, required=True)
    sp.add_argument("--secret", "-s", help="Hex-encoded secret (or pipe via stdin)")
    sp.set_defaults(func=cmd_split)

    # reconstruct
    rc = sub.add_parser("reconstruct", parents=[common], help="Reconstruct a secret from Shamir shares")
    rc.add_argument("--share", action="append", help="JSON share (repeat or pipe via stdin)")
    rc.set_defaults(func=cmd_reconstruct)

    # metrics
    met = sub.add_parser("metrics", parents=[common], help="Show operational metrics")
    met.add_argument("--prometheus", action="store_true", help="Output in Prometheus format")
    met.set_defaults(func=cmd_metrics)

    # license
    lic = sub.add_parser("license", parents=[common], help="Show active license status")
    lic.set_defaults(func=cmd_license)
    # eth-sign
    eth = sub.add_parser(
        "eth-sign", parents=[common],
        help="Sign an Ethereum message or transaction with a secp256k1 key",
    )
    eth.add_argument("key_id", help="secp256k1 key ID to sign with")
    eth_mode = eth.add_mutually_exclusive_group(required=True)
    eth_mode.add_argument(
        "--personal", metavar="MESSAGE",
        help="Sign a human-readable message (EIP-191 personal_sign)",
    )
    eth_mode.add_argument(
        "--tx-file", metavar="JSON_FILE",
        help="Sign an EIP-1559 transaction from a JSON file",
    )
    eth_mode.add_argument(
        "--digest", metavar="HEX32",
        help="Sign a raw 32-byte digest (64 hex chars, no 0x prefix required)",
    )
    eth.set_defaults(func=cmd_eth_sign)

    # eth-address
    etha = sub.add_parser(
        "eth-address", parents=[common],
        help="Print the Ethereum address for a secp256k1 key",
    )
    etha.add_argument("key_id")
    etha.set_defaults(func=cmd_eth_address)

    # audit
    aud = sub.add_parser("audit", parents=[common], help="Inspect or verify the audit log")
    aud.add_argument("--verify", action="store_true", help="Verify HMAC chain integrity")
    aud.add_argument("--raw", action="store_true", help="Output compact JSON (one object per line, no indentation)")
    aud.add_argument("--operation", help="Filter by operation type")
    aud.add_argument("--key-id", help="Filter by key ID")
    aud.add_argument("--since", help="ISO-8601 start timestamp")
    aud.add_argument("--until", help="ISO-8601 end timestamp")
    aud.set_defaults(func=cmd_audit)

    args = parser.parse_args()
    print(
        "PyHSM \u00a9 2026 VectorGuard Labs \u2014 AGPL-3.0 open source. "
        "Commercial license required for proprietary products/SaaS. "
        "Contact: pavon@vectorguardlabs.com",
        file=sys.stderr,
    )
    try:
        args.func(args)
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        sys.exit(130)
    except BrokenPipeError:
        # Silently handle broken pipe (e.g. piping to head)
        sys.exit(0)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
