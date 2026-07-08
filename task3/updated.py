"""
FIXED VERSION - CodeAlpha Cyber Security Internship - Task 3

This is the remediated version of vulnerable_app/app.py.
See SECURITY_REVIEW.md for the full list of findings and explanations.

Run:
    pip install flask werkzeug --break-system-packages
    export FLASK_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
    python app.py
"""

import os
import sqlite3
from flask import Flask, request, render_template, redirect, session, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# [FIXED - Finding 5] Secret key loaded from environment, never hardcoded.
app.secret_key = os.environ.get("FLASK_SECRET_KEY")
if not app.secret_key:
    raise RuntimeError("FLASK_SECRET_KEY environment variable must be set")

DB_PATH = "notes.db"
SAFE_DOWNLOAD_DIR = os.path.abspath("downloads")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY,
                        username TEXT UNIQUE,
                        password_hash TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS notes (
                        id INTEGER PRIMARY KEY,
                        user TEXT,
                        content TEXT)""")

    # [FIXED - Finding 4] Salted, slow password hash instead of raw MD5.
    conn.execute(
        "INSERT OR IGNORE INTO users (id, username, password_hash) VALUES (1, 'admin', ?)",
        (generate_password_hash("admin123"),)
    )
    conn.commit()
    conn.close()


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        # [FIXED - Finding 1] Parameterized query - no string interpolation.
        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        conn.close()

        # [FIXED - Finding 4] Verify with a constant-time, salted check.
        if user and check_password_hash(user["password_hash"], password):
            session["user"] = username
            return redirect("/notes")
        else:
            # [FIXED - Finding 8] Generic error, no internal details leaked.
            app.logger.warning("Failed login attempt for username=%r", username)
            return "Invalid username or password", 401

    return render_template("login.html")


@app.route("/notes", methods=["GET", "POST"])
def notes():
    user = session.get("user")
    if not user:
        return redirect("/login")

    conn = get_db()
    if request.method == "POST":
        content = request.form["content"]
        # [FIXED - Finding 2] Parameterized insert.
        conn.execute(
            "INSERT INTO notes (user, content) VALUES (?, ?)", (user, content)
        )
        conn.commit()

    notes_rows = conn.execute(
        "SELECT content FROM notes WHERE user = ?", (user,)
    ).fetchall()
    conn.close()

    # [FIXED - Finding 3] render_template with Jinja2 autoescaping instead of
    # manual string concatenation - user content can never break out of HTML.
    return render_template("notes.html", user=user, notes=notes_rows)


@app.route("/download")
def download():
    # [FIXED - Finding 6] Filename is restricted to a whitelisted directory;
    # any attempt to escape it (e.g. "../../etc/passwd") is rejected.
    filename = request.args.get("file", "readme.txt")
    full_path = os.path.abspath(os.path.join(SAFE_DOWNLOAD_DIR, filename))
    if not full_path.startswith(SAFE_DOWNLOAD_DIR + os.sep):
        abort(403)
    if not os.path.isfile(full_path):
        abort(404)
    with open(full_path, "r") as f:
        return f.read()


if __name__ == "__main__":
    init_db()
    # [FIXED - Finding 7 & 9] Debug off by default, bound to localhost only.
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)
