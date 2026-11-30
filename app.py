"""Module 2: Flask web interface for the certificate signing system."""

from flask import Flask, render_template

app = Flask(__name__)


@app.route("/")
def index():
    """Home page: introduces the system and its two roles."""
    return render_template("index.html")


if __name__ == "__main__":
    app.run(debug=True)
