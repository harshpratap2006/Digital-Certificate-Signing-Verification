"""Step 5 demo: verify the signature in four scenarios (1 valid, 3 invalid)."""

import os

from Crypto.PublicKey import RSA

from crypto_utils import (BASE_DIR, PUBLIC_KEY_PATH, SIGNATURES_DIR,
                          load_key, verify_signature)

SAMPLE_PATH = os.path.join(BASE_DIR, "samples", "sample.txt")
SIGNATURE_PATH = os.path.join(SIGNATURES_DIR, "sample.sig")


def show_result(test_name, is_valid):
    print(f"{test_name:<52} -> {'VALID' if is_valid else 'INVALID'}")


public_key = load_key(PUBLIC_KEY_PATH)

with open(SIGNATURE_PATH, "rb") as sig_file:
    signature = sig_file.read()

with open(SAMPLE_PATH, "rb") as file:
    original_bytes = file.read()

# Test 1: everything genuine.
show_result("1. Original file + correct signature + real key",
            verify_signature(SAMPLE_PATH, signature, public_key))

# Test 2: file tampered after signing (CGPA 8.2 -> 9.2), then restored.
try:
    with open(SAMPLE_PATH, "wb") as file:
        file.write(original_bytes.replace(b"CGPA: 8.2", b"CGPA: 9.2"))
    show_result("2. Modified file + original signature",
                verify_signature(SAMPLE_PATH, signature, public_key))
finally:
    with open(SAMPLE_PATH, "wb") as file:
        file.write(original_bytes)

# Test 3: signature damaged - flip a single bit of the first byte (in memory only).
corrupted_signature = bytearray(signature)
corrupted_signature[0] ^= 0x01
show_result("3. Original file + corrupted signature",
            verify_signature(SAMPLE_PATH, bytes(corrupted_signature), public_key))

# Test 4: a different key pair, generated in memory only (never saved).
wrong_public_key = RSA.generate(2048).publickey()
show_result("4. Original file + signature + different public key",
            verify_signature(SAMPLE_PATH, signature, wrong_public_key))
