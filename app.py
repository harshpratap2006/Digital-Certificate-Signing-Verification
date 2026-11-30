"""Flask web interface for the certificate signing system."""

from flask import Flask, render_template, request

MAX_UPLOAD_MB = 5

app = Flask(__name__)
# Flask rejects any request body larger than this with HTTP 413.
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024


@app.route("/")
def index():
    """Home page: introduces the system and its two roles."""
    return render_template("index.html")


@app.route("/sign", methods=["GET", "POST"])
def sign():
    """Upload step of certificate signing. Nothing is signed or saved yet."""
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

    content = file.read()
    file.seek(0)  # Rewind so the file can be read again later.

    if not content:
        error = "The uploaded file is empty."
        return render_template("sign.html", error=error), 400

    # Lightweight sanity check only: this does not prove the PDF is valid.
    if not content.startswith(b"%PDF-"):
        error = "The file does not look like a PDF (missing %PDF- header)."
        return render_template("sign.html", error=error), 400

    received = {
        "filename": file.filename,
        "content_type": file.mimetype,
        "size": len(content),
    }
    return render_template("sign.html", received=received)


@app.errorhandler(413)
def file_too_large(error):
    """Friendly page for uploads over the size limit."""
    return render_template("413.html", max_mb=MAX_UPLOAD_MB), 413


if __name__ == "__main__":
    app.run(debug=True)
