import os
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# Parameters
SALT_SIZE = 16          # 16-byte salt
NONCE_SIZE = 12         # 12-byte nonce for AES-GCM
KEY_SIZE = 32           # 32 bytes = AES-256
ITERATIONS = 600_000
TAG_SIZE = 16           # 16-byte GCM authentication tag


def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a 256-bit key from the password using PBKDF2-HMAC-SHA256.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=ITERATIONS,
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_file(input_file: str, output_file: str, password: str) -> None:
    """
    Encrypt a file using AES-256-GCM.
    Output format:
        [16-byte salt][12-byte nonce][16-byte tag][ciphertext]
    """
    with open(input_file, "rb") as f:
        plaintext = f.read()

    # Generate random salt and nonce
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    # Derive encryption key
    key = derive_key(password, salt)

    # Create AES-GCM encryptor
    cipher = Cipher(
        algorithms.AES(key),
        modes.GCM(nonce),
        backend=default_backend(),
    )
    encryptor = cipher.encryptor()

    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    tag = encryptor.tag

    # Store salt + nonce + tag + ciphertext
    with open(output_file, "wb") as f:
        f.write(salt)
        f.write(nonce)
        f.write(tag)
        f.write(ciphertext)

    print(f"Encrypted file written to: {output_file}")


def decrypt_file(input_file: str, output_file: str, password: str) -> None:
    """
    Decrypt a file encrypted with encrypt_file().
    Verifies the GCM authentication tag before returning plaintext.
    Raises an exception if authentication fails.
    """
    with open(input_file, "rb") as f:
        data = f.read()

    # Extract components
    salt = data[:SALT_SIZE]
    nonce = data[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    tag_start = SALT_SIZE + NONCE_SIZE
    tag = data[tag_start:tag_start + TAG_SIZE]
    ciphertext = data[tag_start + TAG_SIZE:]

    # Derive key
    key = derive_key(password, salt)

    # Create AES-GCM decryptor with authentication tag
    cipher = Cipher(
        algorithms.AES(key),
        modes.GCM(nonce, tag),
        backend=default_backend(),
    )
    decryptor = cipher.decryptor()

    try:
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    except Exception as e:
        raise ValueError(
            "Authentication failed: ciphertext has been modified or the password is incorrect."
        ) from e

    with open(output_file, "wb") as f:
        f.write(plaintext)

    print(f"Decrypted file written to: {output_file}")


# Example usage
if __name__ == "__main__":
    password = "StrongPassword123!"

    # Encrypt
    encrypt_file(
        input_file="example.txt",
        output_file="example.enc",
        password=password,
    )

    # Decrypt
    decrypt_file(
        input_file="example.enc",
        output_file="example_decrypted.txt",
        password=password,
    )