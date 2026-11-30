"""Module 1 end-to-end prototype: university signs, employer verifies.

Uses only the functions in crypto_utils.py - no new cryptography here.
"""

import os

from crypto_utils import (BASE_DIR, PRIVATE_KEY_PATH, PUBLIC_KEY_PATH,
                          SIGNATURES_DIR, hash_file, load_key, sign_file,
                          verify_signature)

CERTIFICATE_PATH = os.path.join(BASE_DIR, "samples", "sample.txt")
SIGNATURE_PATH = os.path.join(SIGNATURES_DIR, "sample.sig")


def print_result(is_valid):
    if is_valid:
        print("Result: GENUINE - Signature verified successfully.")
    else:
        print("Result: TAMPERED / INVALID - Signature verification failed.")


# ---------------- University side ----------------
print("=== UNIVERSITY: signing the certificate ===")
private_key = load_key(PRIVATE_KEY_PATH)
print("Certificate SHA-256:", hash_file(CERTIFICATE_PATH).hexdigest())

signature = sign_file(CERTIFICATE_PATH, private_key)

os.makedirs(SIGNATURES_DIR, exist_ok=True)
with open(SIGNATURE_PATH, "wb") as sig_file:
    sig_file.write(signature)
print(f"Signature saved: {SIGNATURE_PATH} ({len(signature)} bytes)")
print()

# ---------------- Employer side ----------------
print("=== EMPLOYER: verifying the received certificate ===")
public_key = load_key(PUBLIC_KEY_PATH)

with open(SIGNATURE_PATH, "rb") as sig_file:
    received_signature = sig_file.read()

print_result(verify_signature(CERTIFICATE_PATH, received_signature, public_key))
print()

# ---------------- Tampering demonstration ----------------
print("=== ATTACK: CGPA changed from 8.2 to 9.2 after signing ===")
with open(CERTIFICATE_PATH, "rb") as file:
    original_bytes = file.read()

try:
    with open(CERTIFICATE_PATH, "wb") as file:
        file.write(original_bytes.replace(b"CGPA: 8.2", b"CGPA: 9.2"))
    print("Certificate SHA-256:", hash_file(CERTIFICATE_PATH).hexdigest())
    print_result(verify_signature(CERTIFICATE_PATH, received_signature, public_key))
finally:
    with open(CERTIFICATE_PATH, "wb") as file:
        file.write(original_bytes)
    print()
    print("Original certificate restored.")
