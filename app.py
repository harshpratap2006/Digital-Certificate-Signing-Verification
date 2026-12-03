"""Flask web interface for the certificate signing system."""

import base64
from io import BytesIO

from flask import Flask, render_template, request, send_file
from werkzeug.utils import secure_filename

from crypto_utils import (KEY_SIZE, PRIVATE_KEY_PATH, PUBLIC_KEY_PATH,
                          hash_bytes, load_key, sign_bytes, verify_bytes)

MAX_UPLOAD_MB = 5
MAX_PDF_BYTES = MAX_UPLOAD_MB * 1024 * 1024
MULTIPART_OVERHEAD_BYTES = 64 * 1024
SIGNATURE_BYTES = KEY_SIZE // 8  # An RSA-2048 signature is 256 bytes.

app = Flask(__name__)
# Allow 64 KB of multipart overhead above the 5 MB PDF limit so /verify can
# receive a 5 MB PDF together with its 256-byte signature.
app.config["MAX_CONTENT_LENGTH"] = MAX_PDF_BYTES + MULTIPART_OVERHEAD_BYTES


@app.route("/")
def index():
    """Home page: introduces the system and its two roles."""
    return render_template("index.html")


def load_private_key():
    """Return the university private key, or None if it cannot be used."""
    try:
        key = load_key(PRIVATE_KEY_PATH)
    except (OSError, ValueError, IndexError, TypeError) as exc:
        # Log only the error type: never log anything from the key file.
        app.logger.error("Cannot load private key: %s", type(exc).__name__)
        return None

    if not key.has_private():
        app.logger.error("Configured key has no private component.")
        return None
    return key


def load_public_key():
    """Return the university public key, or None if it cannot be used."""
    try:
        key = load_key(PUBLIC_KEY_PATH)
    except (OSError, ValueError, IndexError, TypeError) as exc:
        # Log only the error type: never log anything from the key file.
        app.logger.error("Cannot load public key: %s", type(exc).__name__)
        return None

    if key.size_in_bits() != KEY_SIZE:
        app.logger.error("Configured public key has unexpected size.")
        return None
    return key


def validate_pdf_upload(file):
    """Validate an uploaded PDF and return (content, error, status_code)."""
    if file is None:
        return None, "No file was uploaded.", 400

    if file.filename == "":
        return None, "No file was selected.", 400

    if not file.filename.lower().endswith(".pdf"):
        return None, "Only files ending in .pdf are accepted.", 400

    content = file.read()  # Read once; these exact bytes are checked and used.

    if not content:
        return None, "The uploaded file is empty.", 400

    if len(content) > MAX_PDF_BYTES:
        return None, f"The uploaded PDF exceeds the {MAX_UPLOAD_MB} MB limit.", 413

    # Lightweight sanity check only: this does not prove the PDF is valid.
    if not content.startswith(b"%PDF-"):
        return None, "The file does not look like a PDF (missing %PDF- header).", 400

    return content, None, None


def validate_signature_upload(file):
    """Validate an uploaded .sig file and return (content, error, status_code)."""
    if file is None:
        return None, "No signature file was uploaded.", 400

    if file.filename == "":
        return None, "No signature file was selected.", 400

    if not file.filename.lower().endswith(".sig"):
        return None, "Only signature files ending in .sig are accepted.", 400

    content = file.read()

    if not content:
        return None, "The uploaded signature file is empty.", 400

    if len(content) != SIGNATURE_BYTES:
        error = (f"Invalid signature length: expected {SIGNATURE_BYTES} bytes, "
                 f"got {len(content)} bytes.")
        return None, error, 400

    return content, None, None


@app.route("/sign", methods=["GET", "POST"])
def sign():
    """Sign an uploaded certificate PDF. Nothing is saved on the server."""
    if request.method == "GET":
        return render_template("sign.html", max_mb=MAX_UPLOAD_MB)

    file = request.files.get("certificate")
    content, error, status_code = validate_pdf_upload(file)
    if error:
        return render_template("sign.html", error=error, max_mb=MAX_UPLOAD_MB), status_code

    private_key = load_private_key()
    if private_key is None:
        error = ("Signing is unavailable: the university private key "
                 "could not be loaded.")
        return render_template("sign.html", error=error, max_mb=MAX_UPLOAD_MB), 500

    digest = hash_bytes(content).hexdigest()
    signature = sign_bytes(content, private_key)

    result = {
        "filename": file.filename,
        "digest": digest,
        "signature_size": len(signature),
        # Base64 turns the binary signature into text for the hidden field.
        "signature_b64": base64.b64encode(signature).decode("ascii"),
    }
    return render_template("sign.html", result=result, max_mb=MAX_UPLOAD_MB)


@app.route("/sign/download", methods=["POST"])
def sign_download():
    """Send the signature back as a .sig attachment, built in memory."""
    try:
        signature = base64.b64decode(request.form.get("signature", ""),
                                     validate=True)
    except ValueError:
        signature = b""

    if len(signature) != SIGNATURE_BYTES:
        error = "The signature data is missing or invalid. Please sign again."
        return render_template("sign.html", error=error, max_mb=MAX_UPLOAD_MB), 400

    # The filename comes from the browser, so sanitise it before using it.
    name = request.form.get("filename", "")
    if name.lower().endswith(".pdf"):
        name = name[:-4]
    download_name = (secure_filename(name) or "certificate") + ".sig"

    return send_file(BytesIO(signature), mimetype="application/octet-stream",
                     as_attachment=True, download_name=download_name)


@app.route("/verify", methods=["GET", "POST"])
def verify():
    """Verify an uploaded certificate PDF and .sig file using the public key."""
    if request.method == "GET":
        return render_template("verify.html", max_mb=MAX_UPLOAD_MB)

    pdf_file = request.files.get("certificate")
    pdf_content, error, status_code = validate_pdf_upload(pdf_file)
    if error:
        return render_template("verify.html", error=error, max_mb=MAX_UPLOAD_MB), status_code

    sig_file = request.files.get("signature")
    sig_content, error, status_code = validate_signature_upload(sig_file)
    if error:
        return render_template("verify.html", error=error, max_mb=MAX_UPLOAD_MB), status_code

    public_key = load_public_key()
    if public_key is None:
        error = ("Verification is unavailable: the university public key "
                 "could not be loaded.")
        return render_template("verify.html", error=error, max_mb=MAX_UPLOAD_MB), 500

    digest = hash_bytes(pdf_content).hexdigest()
    is_valid = verify_bytes(pdf_content, sig_content, public_key)

    result = {
        "is_valid": is_valid,
        "pdf_filename": pdf_file.filename,
        "sig_filename": sig_file.filename,
        "digest": digest,
        "sig_size": len(sig_content),
    }
    return render_template("verify.html", result=result, max_mb=MAX_UPLOAD_MB)


@app.errorhandler(413)
def file_too_large(error):
    """Friendly page for uploads over the size limit."""
    return render_template("413.html", max_mb=MAX_UPLOAD_MB), 413


if __name__ == "__main__":
    app.run(debug=True)
