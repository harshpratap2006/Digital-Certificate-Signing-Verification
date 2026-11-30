"""Step 4 demo: sign samples/sample.txt with the university's private key."""

import os

from crypto_utils import (BASE_DIR, PRIVATE_KEY_PATH, SIGNATURES_DIR,
                          hash_file, load_key, sign_file)

SAMPLE_PATH = os.path.join(BASE_DIR, "samples", "sample.txt")
SIGNATURE_PATH = os.path.join(SIGNATURES_DIR, "sample.sig")

private_key = load_key(PRIVATE_KEY_PATH)
print(f"Loaded private key: {private_key.size_in_bits()}-bit RSA, "
      f"has private part: {private_key.has_private()}")

print("File SHA-256:      ", hash_file(SAMPLE_PATH).hexdigest())

signature = sign_file(SAMPLE_PATH, private_key)

os.makedirs(SIGNATURES_DIR, exist_ok=True)
with open(SIGNATURE_PATH, "wb") as sig_file:
    sig_file.write(signature)

print(f"Signature length:   {len(signature)} bytes ({len(signature) * 8} bits)")
print(f"Signature (start):  {signature[:16].hex()}...")
print(f"Saved to:           {SIGNATURE_PATH}")

# PSS uses a random salt, so signing the same file again gives a different
# (but equally valid) signature. This second one is not saved.
second_signature = sign_file(SAMPLE_PATH, private_key)
print()
print(f"Second signature:   {second_signature[:16].hex()}...")
print("Same as first?     ", signature == second_signature)
