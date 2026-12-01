"""
tests/test_app.py – Intentionally vulnerable test web application.

Runs a local Flask server with endpoints that are:
  - Vulnerable to LFI/path traversal (for true-positive testing)
  - NOT vulnerable (for false-positive testing)
  - Unstable (for stability detection testing)
  - WAF-like (for WAF detection testing)

Run with: python tests/test_app.py
Then scan: python main.py scan --url "http://localhost:5000/view?file=test.txt"

WARNING: This app is INTENTIONALLY INSECURE. Run only on localhost for testing.
"""
import os
import random
import time
try:
    from flask import Flask, request, abort, jsonify
except ImportError:
    print("Install Flask to run the test app: pip install flask --break-system-packages")
    raise

app = Flask(__name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))


# ── VULNERABLE ENDPOINTS (true positive testing) ────────────────────────────

@app.route("/view")
def view_file():
    """Vulnerable: directly passes 'file' param to open()."""
    filename = request.args.get("file", "index.txt")
    # INTENTIONALLY VULNERABLE - do NOT do this in production
    try:
        full_path = os.path.join(BASE_DIR, filename)
        with open(full_path, "r") as fh:
            return fh.read(), 200, {"Content-Type": "text/plain"}
    except FileNotFoundError:
        return "File not found", 404
    except PermissionError:
        return "Permission denied", 403
    except Exception as exc:
        return f"Error: {exc}", 500


@app.route("/download")
def download():
    """Vulnerable: 'path' param allows directory traversal."""
    file_path = request.args.get("path", "readme.txt")
    # INTENTIONALLY VULNERABLE
    try:
        with open(file_path, "rb") as fh:
            return fh.read(), 200, {"Content-Type": "application/octet-stream"}
    except Exception as exc:
        return str(exc), 500


@app.route("/template")
def render_template_vuln():
    """Vulnerable: 'page' param includes arbitrary file."""
    page = request.args.get("page", "home")
    # INTENTIONALLY VULNERABLE - simulates PHP include()
    try:
        with open(f"templates/{page}.html", "r") as fh:
            return fh.read()
    except FileNotFoundError:
        return "Warning: include(): Failed opening 'templates/notfound.html'", 500


@app.route("/api/resource")
def api_resource():
    """Vulnerable: JSON body 'filepath' param."""
    data = request.get_json(silent=True) or {}
    filepath = data.get("filepath", "public/resource.json")
    # INTENTIONALLY VULNERABLE
    try:
        with open(filepath, "r") as fh:
            return jsonify({"content": fh.read()})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


# ── NOT VULNERABLE (false-positive testing) ─────────────────────────────────

@app.route("/safe/view")
def safe_view():
    """NOT vulnerable: strict allowlist of filenames."""
    ALLOWED = {"home.html", "about.html", "contact.html"}
    filename = request.args.get("file", "home.html")
    if filename not in ALLOWED:
        return "Not found", 404
    return f"<html><body>Content of {filename}</body></html>"


@app.route("/safe/page")
def safe_page():
    """NOT vulnerable: uses indirect reference (integer ID)."""
    page_id = request.args.get("id", "1")
    pages = {"1": "Home", "2": "About", "3": "Contact"}
    content = pages.get(page_id, None)
    if content is None:
        return "Page not found", 404
    return f"<html><body><h1>{content}</h1></body></html>"


# ── UNSTABLE ENDPOINT (stability detection testing) ────────────────────────

@app.route("/unstable")
def unstable():
    """Unstable: response varies randomly (for stability score testing)."""
    file_param = request.args.get("file", "test")
    noise = random.randint(0, 1000)
    random_content = "x" * random.randint(100, 2000)
    return f"Result for {file_param}: {random_content} ({noise})", 200


# ── RATE LIMITING (429 testing) ─────────────────────────────────────────────

_request_counts: dict = {}


@app.route("/rate-limited")
def rate_limited():
    """Simulates rate limiting after N requests."""
    ip = request.remote_addr or "127.0.0.1"
    _request_counts[ip] = _request_counts.get(ip, 0) + 1
    if _request_counts[ip] > 10:
        return "Too Many Requests", 429, {"Retry-After": "5"}
    filename = request.args.get("file", "index.txt")
    return f"Content for {filename}"


# ── WAF SIMULATION ──────────────────────────────────────────────────────────

@app.route("/waf-protected")
def waf_protected():
    """Simulates a WAF that blocks traversal sequences."""
    file_param = request.args.get("file", "index.html")
    block_patterns = ["../", "..\\", "%2e%2e", "%252e", "/etc/", "c:\\"]
    for pat in block_patterns:
        if pat.lower() in file_param.lower():
            return (
                "Access Denied - Request blocked by security policy.",
                403,
                {"X-WAF-Block": "traversal-attempt"},
            )
    return f"<html><body>File: {file_param}</body></html>"


# ── HEALTH CHECK ─────────────────────────────────────────────────────────────

@app.route("/health")
def health():
    return jsonify({"status": "ok", "app": "PathSift Test App"})


@app.route("/")
def index():
    return """<html><body>
<h1>PathSift Test Application</h1>
<p><strong>WARNING: Intentionally vulnerable. For local testing only.</strong></p>
<h2>Vulnerable Endpoints</h2>
<ul>
  <li><a href="/view?file=test.txt">GET /view?file=test.txt</a> — Direct file read (VULNERABLE)</li>
  <li><a href="/download?path=readme.txt">GET /download?path=readme.txt</a> — Path traversal (VULNERABLE)</li>
  <li><a href="/template?page=home">GET /template?page=home</a> — Template include (VULNERABLE)</li>
  <li>POST /api/resource {"filepath":"..."} — JSON body LFI (VULNERABLE)</li>
</ul>
<h2>Safe Endpoints</h2>
<ul>
  <li><a href="/safe/view?file=home.html">GET /safe/view?file=home.html</a> — Allowlist (NOT VULNERABLE)</li>
  <li><a href="/safe/page?id=1">GET /safe/page?id=1</a> — Indirect reference (NOT VULNERABLE)</li>
</ul>
<h2>Special Endpoints</h2>
<ul>
  <li><a href="/unstable?file=test">GET /unstable</a> — Unstable responses</li>
  <li><a href="/rate-limited?file=test">GET /rate-limited</a> — Rate limiter (blocks after 10 req)</li>
  <li><a href="/waf-protected?file=test">GET /waf-protected</a> — WAF simulation</li>
</ul>
</body></html>"""


if __name__ == "__main__":
    print("=" * 60)
    print("PathSift Test Application")
    print("WARNING: Intentionally vulnerable — localhost only!")
    print("=" * 60)
    print("\nVulnerable URLs to test:")
    print("  http://localhost:5000/view?file=index.txt")
    print("  http://localhost:5000/download?path=readme.txt")
    print("  http://localhost:5000/template?page=home")
    print("\nSafe URLs (should NOT be flagged):")
    print("  http://localhost:5000/safe/view?file=home.html")
    print("  http://localhost:5000/safe/page?id=1")
    print()
    app.run(host="127.0.0.1", port=5000, debug=False)
