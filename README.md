# Digital Certificate Signing and Verification System

## Overview

A Flask web application built for a **Cryptography and Network Security (CNS)** college project. It demonstrates how a university can digitally sign academic certificate PDFs using **SHA-256** and **RSA-2048 (RSA-PSS)**, and how employers or members of the public can later verify a certificate's authenticity and integrity using the university's public key.

---

## Features

- **University / Admin signing (`/sign`):** Upload a certificate PDF, compute its SHA-256 digest, sign it with the university's RSA-2048 private key using RSA-PSS, and download the 256-byte `.sig` signature file.
- **Employer / Public verification (`/verify`):** Upload a certificate PDF and a `.sig` file to verify the signature against the university's trusted public key.
- **Clear verification outcomes:** Displays **GENUINE** when the signature matches, or **TAMPERED / INVALID** when verification fails.
- **Input validation & size protection:** Validates `.pdf` extension, `%PDF-` header, `.sig` extension, exact 256-byte RSA-2048 signature length, a 5 MB PDF content limit, and Flask's `MAX_CONTENT_LENGTH` (with a custom `413` error page).
- **Stateless in-request processing:** Uploaded certificates and generated signatures are processed in memory and not permanently stored by the application.

---

## How It Works

**University (Signing):**
```text
Certificate PDF → SHA-256 → RSA-PSS + Private Key → Digital Signature (.sig)
```

**Employer (Verification):**
```text
Certificate PDF + .sig + Trusted University Public Key → RSA-PSS Verification → GENUINE / TAMPERED
```

---

## Tech Stack

- Python
- Flask
- HTML / CSS
- PyCryptodome
- SHA-256
- RSA-2048
- RSA-PSS
- Git / GitHub

---

## CNS Concepts Demonstrated

- **Cryptographic Hashing & Integrity (SHA-256):** Produces a fixed 256-bit digest of the certificate's exact bytes; any modification changes the hash and invalidates the signature.
- **Avalanche Effect:** Changing even a single character in a document flips roughly half of the SHA-256 digest bits (demonstrated in `hash_demo.py`).
- **Asymmetric Cryptography (Private & Public Keys):** Uses an RSA-2048 key pair where the private key is kept secret by the university for signing and the public key is used openly for verification.
- **Digital Signatures (RSA-PSS):** Signs the SHA-256 digest using Probabilistic Signature Scheme (PSS) padding and a random salt, binding the document's bytes to the university's private key.
- **Authentication & Non-Repudiation:** A valid signature confirms the certificate was issued by the holder of the university's private key and cannot be forged without it (assuming the private key remains secure).

---

## Project Structure

```text
.
├── app.py                  # Flask routes, upload validation, and in-memory .sig download
├── crypto_utils.py         # RSA-2048 key generation, SHA-256 hashing, RSA-PSS sign/verify
├── requirements.txt        # Python dependencies (Flask, PyCryptodome)
├── static/
│   └── style.css           # Application styling
├── templates/
│   ├── base.html           # Shared layout and navigation
│   ├── index.html          # Homepage with University and Employer workflows
│   ├── sign.html           # Certificate signing form and result page
│   ├── verify.html         # Certificate verification form and verdict page
│   └── 413.html            # Upload size limit error page
├── samples/
│   └── sample.txt          # Sample text file for Module 1 CLI demos
├── hash_demo.py            # CLI demo: SHA-256 determinism and avalanche effect
├── sign_demo.py            # CLI demo: RSA-PSS signing
├── verify_demo.py          # CLI demo: genuine, tampered, corrupted, and wrong-key checks
├── prototype.py            # CLI end-to-end university sign / employer verify prototype
├── .gitignore              # Excludes .venv, keys/*.pem, *.sig, *.pdf, and cache files
└── .gitattributes          # Enforces exact byte preservation for samples and PDFs
```

*(Local runtime files such as `.venv/`, `keys/*.pem`, and `signatures/*.sig` are intentionally excluded from Git.)*

---

## Installation

1. Create and activate a virtual environment:

```bash
python -m venv .venv
```

On Windows:

```bash
.venv\Scripts\activate
```

2. Install dependencies:

```bash
pip install -r requirements.txt
```

---

## RSA Key Setup

The RSA-2048 key pair is intentionally not stored in Git. Generate a local key pair before running the application:

```bash
python crypto_utils.py
```

This creates `keys/private_key.pem` and `keys/public_key.pem`:
- Keep `keys/private_key.pem` secret—it is used only by `/sign`.
- `keys/public_key.pem` is used by `/verify`.
- Do not regenerate keys after issuing signatures unless intentionally rotating keys, because previously issued `.sig` files depend on the matching public key.

---

## Running

```bash
python app.py
```

Open in your browser:

```text
http://127.0.0.1:5000
```

---

## Usage

### Sign Certificate
1. Open the **Sign Certificate** page (`/sign`).
2. Upload a certificate PDF (maximum 5 MB).
3. Click **Sign certificate**.
4. Review the SHA-256 digest and RSA-PSS signature details.
5. Click **Download Signature** to save the 256-byte `.sig` file.

### Verify Certificate
1. Open the **Verify Certificate** page (`/verify`).
2. Upload the original certificate PDF.
3. Upload the corresponding `.sig` signature file.
4. Click **Verify certificate**.
5. Review the verdict:
   - **GENUINE:** Signature verified successfully against the university's public key.
   - **TAMPERED / INVALID:** Signature verification failed (the PDF may have been modified, the signature may be incorrect, or the files may not belong together).

---

## Test Scenarios

- **Original PDF + correct signature** → `GENUINE`
- **Modified PDF + original signature** → `TAMPERED / INVALID`
- **Original PDF + corrupted 256-byte signature** → `TAMPERED / INVALID`
- **Original PDF + signature from another RSA key pair** → `TAMPERED / INVALID`

---

## Security Notes / Current Limitations

- Administrator authentication is not implemented; this is a local academic prototype.
- Keep the Flask development server bound to localhost (`127.0.0.1`).
- `debug=True` in `app.py` is for local development only.
- The university private key is stored locally in PEM format and is currently unencrypted.
- The `%PDF-` header check is a lightweight sanity check and does not fully parse or validate PDF structure.
- Verification security depends on trusting the configured server-side university public key.
- Uploaded files are not permanently saved by the application, though the web framework may use temporary internal buffering during request handling.

---

## Future Improvements

- Authenticated administrator access for `/sign`
- Encrypted or HSM-backed private-key storage
- Certificate issuance database / audit history
- Stronger PDF structure validation
- Production WSGI deployment configuration
- PKI / X.509 certificate integration

---

## AI Assistance

AI coding assistants were used during development for guidance, code review, debugging, and incremental implementation. The project was built and tested module-by-module, and all cryptographic concepts and code paths were reviewed for understanding.

---

## Screenshots

- Homepage
- Successful signing
- `GENUINE` verification
- `TAMPERED / INVALID` verification
