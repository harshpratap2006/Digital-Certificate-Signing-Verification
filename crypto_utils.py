"""Cryptographic helper functions for the certificate signing system."""

import os

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

KEY_SIZE = 2048

# Build paths relative to this file, so it works no matter where it is run from.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEYS_DIR = os.path.join(BASE_DIR, "keys")
PRIVATE_KEY_PATH = os.path.join(KEYS_DIR, "private_key.pem")
PUBLIC_KEY_PATH = os.path.join(KEYS_DIR, "public_key.pem")
SIGNATURES_DIR = os.path.join(BASE_DIR, "signatures")


def generate_key_pair(key_size=KEY_SIZE):
    """Generate a new RSA key pair and return (private_key, public_key)."""
    private_key = RSA.generate(key_size)
    public_key = private_key.publickey()
    return private_key, public_key


def save_key_pair(private_key, public_key,
                  private_path=PRIVATE_KEY_PATH, public_path=PUBLIC_KEY_PATH):
    """Save both keys to disk in PEM format."""
    os.makedirs(os.path.dirname(private_path), exist_ok=True)

    with open(private_path, "wb") as key_file:
        key_file.write(private_key.export_key(format="PEM"))

    with open(public_path, "wb") as key_file:
        key_file.write(public_key.export_key(format="PEM"))


def _read_file(file_path):
    """Return the exact raw bytes of a file."""
    with open(file_path, "rb") as file:
        return file.read()


def hash_bytes(data):
    """Return a SHA-256 hash object computed from raw bytes."""
    return SHA256.new(data)


def hash_file(file_path):
    """Return a SHA-256 hash object computed from the file's raw bytes."""
    return hash_bytes(_read_file(file_path))


def load_key(key_path):
    """Load an RSA key (private or public) from a PEM file."""
    with open(key_path, "rb") as key_file:
        return RSA.import_key(key_file.read())


def sign_bytes(data, private_key):
    """Sign bytes with RSA-PSS over their SHA-256 hash. Returns signature bytes."""
    data_hash = hash_bytes(data)
    signer = pss.new(private_key)
    return signer.sign(data_hash)


def sign_file(file_path, private_key):
    """Sign a file with RSA-PSS over its SHA-256 hash. Returns signature bytes."""
    return sign_bytes(_read_file(file_path), private_key)


def verify_bytes(data, signature, public_key):
    """Return True if the RSA-PSS signature matches the bytes, else False."""
    data_hash = hash_bytes(data)
    verifier = pss.new(public_key)
    try:
        verifier.verify(data_hash, signature)
        return True
    except ValueError:
        return False


def verify_signature(file_path, signature, public_key):
    """Return True if the RSA-PSS signature matches the file, else False."""
    return verify_bytes(_read_file(file_path), signature, public_key)


if __name__ == "__main__":
    # Never silently replace existing keys: signatures made with the old
    # private key could no longer be verified with a new public key.
    if os.path.exists(PRIVATE_KEY_PATH):
        print(f"Keys already exist in {KEYS_DIR}")
        print("Delete them manually if you really want a new key pair.")
    else:
        print(f"Generating {KEY_SIZE}-bit RSA key pair...")
        private_key, public_key = generate_key_pair()
        save_key_pair(private_key, public_key)
        print(f"Private key saved to: {PRIVATE_KEY_PATH}  (KEEP SECRET)")
        print(f"Public key saved to:  {PUBLIC_KEY_PATH}")
