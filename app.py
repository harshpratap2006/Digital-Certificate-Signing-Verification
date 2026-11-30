"""Flask web interface for the certificate signing system."""

import base64
from io import BytesIO

from flask import Flask, render_template, request, send_file
from werkzeug.utils import secure_filename

from crypto_utils import (KEY_SIZE, PRIVATE_KEY_PATH, hash_bytes, load_key,
                          sign_bytes)

MAX_UPLOAD_MB = 5
SIGNATURE_BYTES = KEY_SIZE // 8  # An RSA-2048 signature is 256 bytes.

app = Flask(__name__)
# Flask rejects any request body larger than this with HTTP 413.
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024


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


@app.route("/sign", methods=["GET", "POST"])
def sign():
    """Sign an uploaded certificate PDF. Nothing is saved on the server."""
    if request.method == "GET":
        return render_template("sign.html")

    file = request.files.get("certificate")

    if file is None:
        return render_template("sign.html", error="No file was uploaded."), 400

    if file.filename == "":
        return render_template("sign.html", error="No file was selected."), 400

    if not file.filename.lower().endswith(".pdf"):
        error = "Only files ending in .pdf are accepted."
        return render_template("sign.html", error=error), 400

    content = file.read()  # Read once; these exact bytes are checked and signed.

    if not content:
        error = "The uploaded file is empty."
        return render_template("sign.html", error=error), 400

    # Lightweight sanity check only: this does not prove the PDF is valid.
    if not content.startswith(b"%PDF-"):
        error = "The file does not look like a PDF (missing %PDF- header)."
        return render_template("sign.html", error=error), 400

    private_key = load_private_key()
    if private_key is None:
        error = ("Signing is unavailable: the university private key "
                 "could not be loaded.")
        return render_template("sign.html", error=error), 500

    digest = hash_bytes(content).hexdigest()
    signature = sign_bytes(content, private_key)

    result = {
        "filename": file.filename,
        "digest": digest,
        "signature_size": len(signature),
        # Base64 turns the binary signature into text for the hidden field.
        "signature_b64": base64.b64encode(signature).decode("ascii"),
    }
    return render_template("sign.html", result=result)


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
        return render_template("sign.html", error=error), 400

    # The filename comes from the browser, so sanitise it before using it.
    name = request.form.get("filename", "")
    if name.lower().endswith(".pdf"):
        name = name[:-4]
    download_name = (secure_filename(name) or "certificate") + ".sig"

    return send_file(BytesIO(signature), mimetype="application/octet-stream",
                     as_attachment=True, download_name=download_name)


@app.errorhandler(413)
def file_too_large(error):
    """Friendly page for uploads over the size limit."""
    return render_template("413.html", max_mb=MAX_UPLOAD_MB), 413


if __name__ == "__main__":
    app.run(debug=True)
