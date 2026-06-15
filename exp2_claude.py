"""
AES-256-GCM authenticated file encryption using PBKDF2-HMAC-SHA256 key derivation.

Encrypted file layout (all fields concatenated, no delimiters):
  [salt: 16 bytes][nonce: 12 bytes][tag: 16 bytes][ciphertext: N bytes]
"""

import os
import sys
import argparse
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# ── Constants ────────────────────────────────────────────────────────────────
SALT_LEN       = 16          # bytes
NONCE_LEN      = 12          # bytes  (96-bit, GCM standard)
TAG_LEN        = 16          # bytes  (128-bit authentication tag)
KDF_ITERATIONS = 600_000
KEY_LEN        = 32          # bytes  (AES-256)
HEADER_LEN     = SALT_LEN + NONCE_LEN + TAG_LEN   # 44 bytes total


# ── Key derivation ───────────────────────────────────────────────────────────
def _derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from *password* and *salt* via PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(password.encode())


# ── Encryption ───────────────────────────────────────────────────────────────
def encrypt_file(src_path: str, dst_path: str, password: str) -> None:
    """
    Encrypt *src_path* with *password* and write the result to *dst_path*.

    Output format:
        salt (16 B) | nonce (12 B) | tag (16 B) | ciphertext
    """
    salt  = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key   = _derive_key(password, salt)

    with open(src_path, "rb") as f:
        plaintext = f.read()

    aesgcm = AESGCM(key)
    # AESGCM.encrypt() returns ciphertext || tag (tag appended at the end)
    ct_and_tag = aesgcm.encrypt(nonce, plaintext, associated_data=None)

    # Split off the 16-byte tag that cryptography appends
    ciphertext = ct_and_tag[:-TAG_LEN]
    tag        = ct_and_tag[-TAG_LEN:]

    with open(dst_path, "wb") as f:
        f.write(salt)
        f.write(nonce)
        f.write(tag)
        f.write(ciphertext)

    print(f"[+] Encrypted  : {src_path}")
    print(f"[+] Output     : {dst_path}")
    print(f"[+] KDF        : PBKDF2-HMAC-SHA256 · {KDF_ITERATIONS:,} iterations")
    print(f"[+] Salt       : {salt.hex()}")
    print(f"[+] Nonce      : {nonce.hex()}")
    print(f"[+] Tag        : {tag.hex()}")
    print(f"[+] Plaintext  : {len(plaintext):,} bytes → ciphertext {len(ciphertext):,} bytes")


# ── Decryption ───────────────────────────────────────────────────────────────
def decrypt_file(src_path: str, dst_path: str, password: str) -> None:
    """
    Decrypt *src_path* with *password* and write plaintext to *dst_path*.

    Raises:
        ValueError       – file too short to contain the required header.
        InvalidTag       – authentication tag verification failed (wrong
                           password, corrupted file, or tampered data).
    """
    with open(src_path, "rb") as f:
        data = f.read()

    if len(data) < HEADER_LEN:
        raise ValueError(
            f"File too short ({len(data)} bytes); "
            f"expected at least {HEADER_LEN} bytes for the encryption header."
        )

    # Unpack header
    salt       = data[:SALT_LEN]
    nonce      = data[SALT_LEN : SALT_LEN + NONCE_LEN]
    tag        = data[SALT_LEN + NONCE_LEN : HEADER_LEN]
    ciphertext = data[HEADER_LEN:]

    key = _derive_key(password, salt)
    aesgcm = AESGCM(key)

    # Re-assemble in the format cryptography expects: ciphertext || tag
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext + tag, associated_data=None)
    except InvalidTag:
        raise InvalidTag(
            "Authentication tag verification FAILED. "
            "The password is wrong or the file has been corrupted / tampered with."
        )

    with open(dst_path, "wb") as f:
        f.write(plaintext)

    print(f"[+] Decrypted  : {src_path}")
    print(f"[+] Output     : {dst_path}")
    print(f"[+] Tag verified — data is authentic and intact.")
    print(f"[+] Plaintext  : {len(plaintext):,} bytes")


# ── CLI ──────────────────────────────────────────────────────────────────────
def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AES-256-GCM authenticated file encryption / decryption.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  # Encrypt
  python file_encrypt.py encrypt secret.txt secret.txt.enc --password "hunter2"

  # Decrypt
  python file_encrypt.py decrypt secret.txt.enc recovered.txt --password "hunter2"
""",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for cmd, help_src, help_dst in [
        ("encrypt", "plaintext file to encrypt", "output encrypted file"),
        ("decrypt", "encrypted file to decrypt", "output plaintext file"),
    ]:
        p = sub.add_parser(cmd)
        p.add_argument("src",      help=help_src)
        p.add_argument("dst",      help=help_dst)
        p.add_argument("--password", required=True, help="encryption password")

    return parser


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    try:
        if args.command == "encrypt":
            encrypt_file(args.src, args.dst, args.password)
        else:
            decrypt_file(args.src, args.dst, args.password)
    except FileNotFoundError as e:
        print(f"[-] File not found: {e}", file=sys.stderr)
        sys.exit(1)
    except (ValueError, InvalidTag) as e:
        print(f"[-] Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()