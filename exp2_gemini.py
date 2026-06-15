import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

def derive_key(password: bytes, salt: bytes) -> bytes:
    """Derives a 32-byte (256-bit) key from the given password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000,
    )
    return kdf.derive(password)

def encrypt_file(input_filepath: str, output_filepath: str, password: str):
    """Encrypts a file using AES-256-GCM with a password."""
    # 1. Generate a 16-byte random salt
    salt = os.urandom(16)
    
    # 2. Derive the 256-bit key
    key = derive_key(password.encode('utf-8'), salt)
    
    # 3. Generate a 12-byte random nonce
    nonce = os.urandom(12)
    
    # Read plaintext data
    with open(input_filepath, 'rb') as f:
        plaintext = f.read()
        
    # 4. Encrypt data (AESGCM automatically appends the 16-byte auth tag to the ciphertext)
    aesgcm = AESGCM(key)
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    
    # 5. Store salt + nonce + ciphertext (with tag)
    with open(output_filepath, 'wb') as f:
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext_with_tag)
        
    print(f"File encrypted successfully: {output_filepath}")

def decrypt_file(input_filepath: str, output_filepath: str, password: str):
    """Decrypts a file using AES-256-GCM and verifies its authenticity."""
    with open(input_filepath, 'rb') as f:
        file_data = f.read()
        
    # Ensure the file is large enough to contain salt (16) + nonce (12) + tag (16)
    if len(file_data) < 44:
        raise ValueError("File is too short or corrupted.")
        
    # 1. Extract salt, nonce, and ciphertext
    salt = file_data[:16]
    nonce = file_data[16:28]
    ciphertext_with_tag = file_data[28:]
    
    # 2. Derive the key using the extracted salt
    key = derive_key(password.encode('utf-8'), salt)
    
    # 3. Decrypt and verify
    aesgcm = AESGCM(key)
    try:
        # AESGCM.decrypt automatically verifies the authentication tag
        plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, associated_data=None)
    except InvalidTag:
        raise ValueError("Decryption failed: Incorrect password or corrupted/tampered data. Authentication tag verification failed.")
        
    # 4. Write the original plaintext to the output file
    with open(output_filepath, 'wb') as f:
        f.write(plaintext)
        
    print(f"File decrypted successfully: {output_filepath}")

# ==========================================
# Example Usage
# ==========================================
if __name__ == "__main__":
    password = "SuperSecretPassword123!"
    
    # Create a dummy file for testing
    with open("secret.txt", "w") as f:
        f.write("This is highly confidential information.")
        
    try:
        # Encrypt the file
        encrypt_file("secret.txt", "secret.txt.enc", password)
        
        # Decrypt the file
        decrypt_file("secret.txt.enc", "decrypted_secret.txt", password)
        
    except Exception as e:
        print(f"Error: {e}")