"""
SQLReconX v3 — Vulnerable Test Target
Covers: GET param, POST form, JSON body, XML body, header injection, second-order
Run: python test_target/vulnerable_app.py
Then scan: sqlreconx scan "http://127.0.0.1:5000/item?id=1"
"""
from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)


def get_conn():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT,
            email TEXT,
            role TEXT
        );
        CREATE TABLE products (
            id INTEGER PRIMARY KEY,
            name TEXT,
            price REAL,
            category TEXT
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            product_id INTEGER,
            quantity INTEGER
        );
        CREATE TABLE stored_inputs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            value TEXT
        );

        INSERT INTO users VALUES (1,'admin','admin@target.local','admin');
        INSERT INTO users VALUES (2,'bhoku','bhoku@target.local','user');
        INSERT INTO users VALUES (3,'guest','guest@target.local','guest');

        INSERT INTO products VALUES (1,'Widget A',9.99,'tools');
        INSERT INTO products VALUES (2,'Widget B',19.99,'tools');
        INSERT INTO products VALUES (3,'Exploit Kit',0.01,'security');

        INSERT INTO orders VALUES (1,1,1,5);
        INSERT INTO orders VALUES (2,2,2,2);
    """)
    conn.commit()
    return conn


DB = get_conn()


def execute(query, default="none"):
    try:
        c = DB.cursor()
        c.execute(query)
        row = c.fetchone()
        return str(row[0]) if row else default
    except Exception as e:
        return f"SQL Error: {e}"


# ── 1. GET query parameter (classic) ─────────────────────────────────
@app.route("/item")
def item():
    item_id = request.args.get("id", "1")
    result = execute(f"SELECT name FROM products WHERE id = {item_id}")
    return f"Product: {result}"


# ── 2. GET string parameter ───────────────────────────────────────────
@app.route("/search")
def search():
    q = request.args.get("q", "")
    result = execute(f"SELECT username FROM users WHERE username = '{q}'")
    return f"User: {result}"


# ── 3. POST form-encoded ──────────────────────────────────────────────
@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    result = execute(f"SELECT role FROM users WHERE username='{username}' AND email='{password}'")
    return f"Role: {result}"


# ── 4. JSON body injection ────────────────────────────────────────────
@app.route("/api/user", methods=["POST"])
def api_user():
    data = request.get_json(silent=True) or {}
    user_id = data.get("id", 1)
    result = execute(f"SELECT username FROM users WHERE id = {user_id}")
    return jsonify({"user": result})


# ── 5. XML body injection ─────────────────────────────────────────────
@app.route("/api/xml", methods=["POST"])
def api_xml():
    import re
    xml = request.data.decode("utf-8", errors="replace")
    match = re.search(r"<id>(.*?)</id>", xml, re.DOTALL)
    user_id = match.group(1) if match else "1"
    result = execute(f"SELECT username FROM users WHERE id = {user_id}")
    return f"<response><user>{result}</user></response>"


# ── 6. Header injection (X-Forwarded-For logged to DB) ───────────────
@app.route("/log")
def log_visit():
    xff = request.headers.get("X-Forwarded-For", "127.0.0.1")
    result = execute(f"SELECT COUNT(*) FROM users WHERE role = '{xff}'")
    return f"Logged. Count: {result}"


# ── 7. Second-order: store then retrieve ─────────────────────────────
@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "")
    DB.cursor().execute("INSERT INTO stored_inputs(value) VALUES (?)", (username,))
    DB.commit()
    return "Registered!"


@app.route("/profile")
def profile():
    # Second-order: retrieves stored value unsafely
    stored = execute("SELECT value FROM stored_inputs ORDER BY id DESC LIMIT 1")
    result = execute(f"SELECT role FROM users WHERE username = '{stored}'")
    return f"Profile role: {result}"


# ── 8. Order-by injection ─────────────────────────────────────────────
@app.route("/products")
def products():
    sort = request.args.get("sort", "id")
    try:
        c = DB.cursor()
        c.execute(f"SELECT name, price FROM products ORDER BY {sort}")
        rows = c.fetchall()
        return "<br>".join(f"{r[0]}: ${r[1]}" for r in rows)
    except Exception as e:
        return f"SQL Error: {e}", 500


if __name__ == "__main__":
    print("=" * 60)
    print("  SQLReconX v3 — Vulnerable Test Target")
    print("  http://127.0.0.1:5000")
    print()
    print("  Endpoints:")
    print("    GET  /item?id=1           — numeric GET param")
    print("    GET  /search?q=admin      — string GET param")
    print("    POST /login               — form POST (username/password)")
    print("    POST /api/user            — JSON body injection")
    print("    POST /api/xml             — XML body injection")
    print("    GET  /log (X-Forwarded-For header)")
    print("    POST /register            — second-order (write)")
    print("    GET  /profile             — second-order (read)")
    print("    GET  /products?sort=id    — ORDER BY injection")
    print("=" * 60)
    app.run(host="127.0.0.1", port=5000, debug=False)
