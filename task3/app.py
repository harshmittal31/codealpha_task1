"""
VULNERABLE SAMPLE APP - for educational security review purposes ONLY.
CodeAlpha Cyber Security Internship - Task 3: Secure Coding Review

This is a small Flask "notes" app used as the SUBJECT of a security audit.
It intentionally contains common real-world vulnerabilities (OWASP Top 10
style issues) so they can be identified and documented in SECURITY_REVIEW.md.

DO NOT deploy this file anywhere. It exists only to be reviewed and fixed.
"""

import sqlite3
import hashlib
from flask import Flask, request, render_template_string, redirect, session

app = Flask(__name__)
app.secret_key = "dev12345"          # [FINDING] Hardcoded, weak secret key
app.config["DEBUG"] = True           # [FINDING] Debug mode enabled

DB_PATH = "notes.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY,
                        username TEXT,
                        password TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS notes (
                        id INTEGER PRIMARY KEY,
                        user TEXT,
                        content TEXT)""")
    # [FINDING] Weak password hashing (MD5, no salt)
    conn.execute("INSERT OR IGNORE INTO users (id, username, password) VALUES (1, 'admin', ?)",
                 (hashlib.md5("admin123".encode()).hexdigest(),))
    conn.commit()
    conn.close()


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        pw_hash = hashlib.md5(password.encode()).hexdigest()

        # [FINDING] SQL Injection - string formatting into query
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{pw_hash}'"
        conn = get_db()
        user = conn.execute(query).fetchone()
        conn.close()

        if user:
            session["user"] = username
            return redirect("/notes")
        else:
            # [FINDING] Verbose error reveals internal query (info disclosure)
            return f"Login failed for query: {query}"

    return """
        <form method="post">
            Username: <input name="username"><br>
            Password: <input name="password" type="password"><br>
            <input type="submit">
        </form>
    """


@app.route("/notes", methods=["GET", "POST"])
def notes():
    user = session.get("user")
    if not user:
        return redirect("/login")

    conn = get_db()
    if request.method == "POST":
        content = request.form["content"]
        # [FINDING] SQL Injection here too (string interpolation)
        conn.execute(f"INSERT INTO notes (user, content) VALUES ('{user}', '{content}')")
        conn.commit()

    notes_rows = conn.execute("SELECT content FROM notes WHERE user = ?", (user,)).fetchall()
    conn.close()

    # [FINDING] Stored XSS - user content rendered without escaping (render_template_string
    # + unescaped interpolation of untrusted data)
    notes_html = "".join(f"<li>{n['content']}</li>" for n in notes_rows)
    page = f"""
        <h1>Notes for {user}</h1>
        <ul>{notes_html}</ul>
        <form method="post">
            <input name="content">
            <input type="submit">
        </form>
    """
    return render_template_string(page)


@app.route("/download")
def download():
    # [FINDING] Path traversal - filename taken directly from user input
    filename = request.args.get("file", "readme.txt")
    with open(filename, "r") as f:
        return f.read()


if __name__ == "__main__":
    init_db()
    # [FINDING] Bound to all interfaces with debug enabled
    app.run(host="0.0.0.0", port=5000, debug=True)
