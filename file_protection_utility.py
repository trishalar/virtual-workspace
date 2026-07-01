"""
File Protection Utility
Encrypts and decrypts file content using a password-derived key (Fernet/AES).
Falls back to XOR obfuscation if the 'cryptography' package is unavailable.
"""

import os
import sys
import hashlib
import getpass

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    import base64
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False


PROTECTED_EXTENSION = ".protected"
SALT_SIZE = 16


# --- Fernet (AES-128-CBC + HMAC) encryption ---

def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 32-byte key from a password using PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def encrypt_file(filepath: str, password: str) -> str:
    """Encrypt a file and save it with the .protected extension."""
    with open(filepath, "rb") as f:
        data = f.read()

    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    fernet = Fernet(key)
    encrypted = fernet.encrypt(data)

    output_path = filepath + PROTECTED_EXTENSION
    with open(output_path, "wb") as f:
        f.write(salt + encrypted)  # prepend salt for decryption

    return output_path


def decrypt_file(filepath: str, password: str) -> str:
    """Decrypt a .protected file and restore the original."""
    with open(filepath, "rb") as f:
        raw = f.read()

    salt = raw[:SALT_SIZE]
    encrypted = raw[SALT_SIZE:]

    key = derive_key(password, salt)
    fernet = Fernet(key)

    try:
        data = fernet.decrypt(encrypted)
    except InvalidToken:
        raise ValueError("Incorrect password or corrupted file.")

    output_path = filepath.replace(PROTECTED_EXTENSION, "")
    if output_path == filepath:
        output_path = filepath + ".restored"

    with open(output_path, "wb") as f:
        f.write(data)

    return output_path


# --- XOR fallback (no external dependencies) ---

def xor_process(data: bytes, password: str) -> bytes:
    """Simple XOR cipher — symmetric, works for both encrypt and decrypt."""
    key = hashlib.sha256(password.encode()).digest()
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def encrypt_file_xor(filepath: str, password: str) -> str:
    with open(filepath, "rb") as f:
        data = f.read()
    output_path = filepath + PROTECTED_EXTENSION
    with open(output_path, "wb") as f:
        f.write(xor_process(data, password))
    return output_path


def decrypt_file_xor(filepath: str, password: str) -> str:
    with open(filepath, "rb") as f:
        data = f.read()
    output_path = filepath.replace(PROTECTED_EXTENSION, "")
    if output_path == filepath:
        output_path = filepath + ".restored"
    with open(output_path, "wb") as f:
        f.write(xor_process(data, password))
    return output_path


# --- CLI ---

def main():
    print("=" * 50)
    print("         File Protection Utility")
    if not CRYPTO_AVAILABLE:
        print("  [!] 'cryptography' not installed — using XOR fallback")
        print("  Install it: pip install cryptography")
    print("=" * 50)

    while True:
        print("\nOptions:")
        print("  1. Protect a file (encrypt)")
        print("  2. Restore a file (decrypt)")
        print("  3. Quit")

        choice = input("\nChoice: ").strip()

        if choice == "3":
            print("Goodbye!")
            break

        if choice not in ("1", "2"):
            print("Invalid choice.")
            continue

        filepath = input("File path: ").strip().strip('"')
        if not os.path.isfile(filepath):
            print(f"File not found: {filepath}")
            continue

        password = getpass.getpass("Password: ")
        if not password:
            print("Password cannot be empty.")
            continue

        try:
            if choice == "1":
                if CRYPTO_AVAILABLE:
                    out = encrypt_file(filepath, password)
                else:
                    out = encrypt_file_xor(filepath, password)
                print(f"\nFile protected successfully: {out}")

            elif choice == "2":
                if CRYPTO_AVAILABLE:
                    out = decrypt_file(filepath, password)
                else:
                    out = decrypt_file_xor(filepath, password)
                print(f"\nFile restored successfully: {out}")

        except ValueError as e:
            print(f"\nError: {e}")
        except Exception as e:
            print(f"\nUnexpected error: {e}")


if __name__ == "__main__":
    main()
