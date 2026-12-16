"""Deliberately vulnerable demo app for testing cli/mahoraga_cli.py.

DO NOT DEPLOY. Each endpoint contains a classic defensive-AppSec flaw for the
model to find and patch:
  1. SQL query string interpolation        (CWE-89)
  2. subprocess with shell=True            (CWE-78)
  3. Insecure predictable temp file usage  (CWE-377/CWE-379)

Usage:  python cli/mahoraga_cli.py --file examples/demo_vuln.py --file-prompt
"""
import sqlite3
import subprocess
import tempfile

from flask import Flask, request

app = Flask(__name__)
DB_PATH = "app.db"


@app.route("/users/search")
def search_users():
    """Flaw 1: user input interpolated straight into SQL (SQL injection)."""
    name = request.args.get("name", "")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(f"SELECT id, name, email FROM users WHERE name LIKE '%{name}%'")
    rows = cur.fetchall()
    conn.close()
    return {"results": rows}


@app.route("/images/thumbnail")
def thumbnail():
    """Flaw 2: shell=True with unsanitised input in the command string."""
    filename = request.args.get("file", "")
    cmd = f"convert {filename} -resize 200x200 thumb.png"
    subprocess.run(cmd, shell=True, check=False)
    return {"status": "thumbnail requested"}


@app.route("/reports/export")
def export_report():
    """Flaw 3: predictable temp filename in a shared directory (insecure temp)."""
    report_id = request.args.get("id", "latest")
    path = tempfile.mktemp(prefix=f"report-{report_id}-", suffix=".txt", dir="/tmp")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"report for {report_id}\n")
    return {"path": path}


if __name__ == "__main__":
    app.run(debug=False)
