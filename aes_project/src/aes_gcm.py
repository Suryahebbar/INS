"""
AES-GCM encryption/decryption with PBKDF2-HMAC-SHA256 key derivation.

Usage examples (Windows PowerShell):

  # Encrypt a message (prints base64 payload)
  python src/aes_gcm.py encrypt -p "correct horse battery staple" -m "hello world"

  # Decrypt a payload (prints plaintext)
  python src/aes_gcm.py decrypt -p "correct horse battery staple" -d "<base64_payload>"

  # Encrypt a file to base64 payload file
  python src/aes_gcm.py encrypt-file -p "mypassword" -i input.txt -o payload.b64

  # Decrypt a file payload to plaintext output file
  python src/aes_gcm.py decrypt-file -p "mypassword" -i payload.b64 -o output.txt
"""
from __future__ import annotations

import argparse
import base64
import os
import sys
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Security constants
KDF_SALT_SIZE = 16  # 16 bytes random salt per derivation
KDF_ITERATIONS = 200_000  # slows brute-force
AES_KEY_SIZE = 32  # 256-bit key
GCM_NONCE_SIZE = 12  # 12 bytes nonce as recommended for AES-GCM


def derive_key_from_password(password: str, salt: bytes, iterations: int = KDF_ITERATIONS) -> bytes:
    """Derive a 256-bit key from a password using PBKDF2-HMAC-SHA256.

    Security-critical: A new random salt MUST be used for each derivation to
    prevent precomputation/rainbow-table attacks. A high iteration count slows
    down brute-force attempts.
    """
    if not isinstance(password, str):
        raise TypeError("password must be a str")
    if not isinstance(salt, (bytes, bytearray)):
        raise TypeError("salt must be bytes")
    if len(salt) < KDF_SALT_SIZE:
        raise ValueError("salt must be at least 16 bytes")
    if iterations < 1:
        raise ValueError("iterations must be >= 1")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    key = kdf.derive(password.encode("utf-8"))
    return key


def encrypt_message(plaintext_bytes: bytes, password: str) -> str:
    """Encrypt bytes with AES-GCM and return base64(salt || nonce || ciphertext).

    Security-critical:
    - A fresh random salt is generated for PBKDF2 every time.
    - A fresh random 12-byte nonce is generated for every encryption.
    - The (salt, nonce) are stored with the ciphertext; they are NOT secret.
    - Never reuse the same (key, nonce) pair.
    """
    if not isinstance(plaintext_bytes, (bytes, bytearray)):
        raise TypeError("plaintext_bytes must be bytes")
    salt = os.urandom(KDF_SALT_SIZE)
    key = derive_key_from_password(password, salt)

    nonce = os.urandom(GCM_NONCE_SIZE)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, bytes(plaintext_bytes), associated_data=None)
    payload = salt + nonce + ct
    return base64.b64encode(payload).decode("ascii")


def decrypt_message(payload_b64: str, password: str) -> bytes:
    """Decrypt base64(salt || nonce || ciphertext) and return plaintext bytes.

    Raises InvalidTag if authentication fails (e.g., wrong password or tampered data).
    """
    if not isinstance(payload_b64, str):
        raise TypeError("payload_b64 must be a str")
    try:
        payload = base64.b64decode(payload_b64, validate=True)
    except Exception as e:
        raise ValueError("payload_b64 is not valid base64") from e

    if len(payload) < KDF_SALT_SIZE + GCM_NONCE_SIZE + 16:
        raise ValueError("payload too short")

    salt = payload[:KDF_SALT_SIZE]
    nonce = payload[KDF_SALT_SIZE:KDF_SALT_SIZE + GCM_NONCE_SIZE]
    ct = payload[KDF_SALT_SIZE + GCM_NONCE_SIZE:]

    key = derive_key_from_password(password, salt)
    aesgcm = AESGCM(key)
    # InvalidTag is raised if authentication fails.
    pt = aesgcm.decrypt(nonce, ct, associated_data=None)
    return pt


def _cmd_encrypt(args: argparse.Namespace) -> int:
    if args.message is not None:
        pt = args.message.encode("utf-8")
    elif args.infile is not None:
        with open(args.infile, "rb") as f:
            pt = f.read()
    else:
        print("Must provide -m/--message or -i/--infile", file=sys.stderr)
        return 2

    payload = encrypt_message(pt, args.password)
    if args.outfile:
        with open(args.outfile, "w", encoding="utf-8") as f:
            f.write(payload)
    else:
        print(payload)
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    if args.data is not None:
        payload = args.data
    elif args.infile is not None:
        with open(args.infile, "r", encoding="utf-8") as f:
            payload = f.read()
    else:
        print("Must provide -d/--data or -i/--infile", file=sys.stderr)
        return 2

    try:
        pt = decrypt_message(payload, args.password)
    except InvalidTag:
        print("Authentication failed: wrong password or data tampered.", file=sys.stderr)
        return 1
    if args.outfile:
        with open(args.outfile, "wb") as f:
            f.write(pt)
    else:
        try:
            print(pt.decode("utf-8"))
        except UnicodeDecodeError:
            # If binary, write base64 to stdout to avoid mojibake
            print(base64.b64encode(pt).decode("ascii"))
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="AES-GCM with PBKDF2 encryption tool")
    sub = p.add_subparsers(dest="command", required=True)

    pe = sub.add_parser("encrypt", help="Encrypt a message or file to base64 payload", aliases=["encrypt-file"])
    pe.add_argument("-p", "--password", required=True, help="Password for key derivation")
    pe_group = pe.add_mutually_exclusive_group(required=True)
    pe_group.add_argument("-m", "--message", help="Plaintext message string")
    pe_group.add_argument("-i", "--infile", help="Path to input file (binary ok)")
    pe.add_argument("-o", "--outfile", help="Write base64 payload to file")
    pe.set_defaults(func=_cmd_encrypt)

    pd = sub.add_parser("decrypt", help="Decrypt a base64 payload to plaintext", aliases=["decrypt-file"])
    pd.add_argument("-p", "--password", required=True, help="Password for key derivation")
    pd_group = pd.add_mutually_exclusive_group(required=True)
    pd_group.add_argument("-d", "--data", help="Base64 payload string")
    pd_group.add_argument("-i", "--infile", help="Path to file containing base64 payload")
    pd.add_argument("-o", "--outfile", help="Write plaintext to file (binary)")
    pd.set_defaults(func=_cmd_decrypt)

    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
