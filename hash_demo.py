"""Step 3 demo: SHA-256 determinism and the avalanche effect."""

import os

from crypto_utils import BASE_DIR, hash_file

SAMPLE_PATH = os.path.join(BASE_DIR, "samples", "sample.txt")


def count_different_bits(digest_a, digest_b):
    """Count how many of the 256 bits differ between two digests."""
    return sum(bin(a ^ b).count("1") for a, b in zip(digest_a, digest_b))


with open(SAMPLE_PATH, "rb") as file:
    original_bytes = file.read()

print("Original file contents:")
print(original_bytes.decode())

# 1. Hash the original file.
original_hash = hash_file(SAMPLE_PATH)
print("Original hash:", original_hash.hexdigest())

# 2. Hash the unchanged file again -> must be identical (determinism).
repeated_hash = hash_file(SAMPLE_PATH)
print("Repeated hash:", repeated_hash.hexdigest())
print("Same digest?  ", original_hash.digest() == repeated_hash.digest())
print()

# 3. Temporarily tamper with the file, then always restore it.
try:
    tampered_bytes = original_bytes.replace(b"CGPA: 8.2", b"CGPA: 9.2")
    with open(SAMPLE_PATH, "wb") as file:
        file.write(tampered_bytes)
    print("Changed 'CGPA: 8.2' -> 'CGPA: 9.2' (one character)")

    modified_hash = hash_file(SAMPLE_PATH)
    print("Original hash:", original_hash.hexdigest())
    print("Modified hash:", modified_hash.hexdigest())

    changed_bits = count_different_bits(original_hash.digest(), modified_hash.digest())
    print(f"Bits changed:  {changed_bits} of 256 ({changed_bits / 256:.0%})")
finally:
    with open(SAMPLE_PATH, "wb") as file:
        file.write(original_bytes)
    print()
    print("Sample file restored.")
