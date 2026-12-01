"""
Deliberately vulnerable Flask app — FOR LOCAL SCANNER TESTING ONLY.

Never deploy this anywhere reachable from the internet. Every endpoint here
reflects user input completely unescaped on purpose, so the scanner has a
known-good target to validate its detection logic against.

v0.4.0 lab expansion: added all XSS context types from the master spec:
  - Unquoted HTML attribute
  - Event handler attribute
  - JavaScript expression (not just string)
  - JavaScript template literal
  - SVG context
  - Style attribute (inline CSS)
  - Stored simulation (in-memory store, two-user view)
  - DOM XSS sink
  - CSP headers (for CSP analysis testing)
  - Multi-parameter (for parameter intelligence testing)
  - WAF with partial bypass (some payloads get through)
  - Server-side transformation examples (encoding, stripping, truncation)
"""
from flask import Flask, request, make_response
import time

app = Flask(__name__)

# In-memory store for stored-XSS simulation (resets on restart)
_store: list[dict] = []


def page(body_html: str, extra_headers: dict | None = None, csp: str | None = None) -> "Response":
    content = f"""<!DOCTYPE html>
<html><head><title>XSS Lab</title></head>
<body>
{body_html}
</body></html>"""
    resp = make_response(content)
    if csp:
        resp.headers["Content-Security-Policy"] = csp
    if extra_headers:
        for k, v in extra_headers.items():
            resp.headers[k] = v
    return resp


@app.route("/")
def index():
    endpoints = [
        # Core context types
        ("/html_text?q=hello",                "HTML text body (raw reflection)"),
        ("/attribute?q=hello",                "Quoted HTML attribute (value=\"INPUT\")"),
        ("/attribute_unquoted?q=hello",       "Unquoted HTML attribute (value=INPUT)"),
        ("/attribute_event?q=hello",          "Event handler attribute (onclick=INPUT)"),
        ("/javascript?q=hello",               "JavaScript string literal (var x=\"INPUT\")"),
        ("/javascript_expr?q=1",              "JavaScript expression (var x=INPUT)"),
        ("/javascript_template?q=hello",      "JavaScript template literal (`${INPUT}`)"),
        ("/url?q=/default",                   "URL/href attribute (href=\"INPUT\")"),
        ("/css?q=red",                        "CSS property value (color:INPUT)"),
        ("/style_attr?q=color:red",           "Inline style attribute (style=\"INPUT\")"),
        ("/html_comment?q=hello",             "HTML comment (<!-- INPUT -->)"),
        ("/svg?q=hello",                      "SVG context (inside an <svg> element)"),
        # Multi-param (parameter intelligence testing)
        ("/search?q=hello&redirect=/home&callback=fn&page=1",
         "Multi-param: q(search), redirect(URL), callback(JS), page(numeric)"),
        # Encoding/transform variants
        ("/encode_html?q=hello",              "Server HTML-entity-encodes output (SAFE — should NOT fire)"),
        ("/encode_strip?q=hello",             "Server strips <script> tags (partial filter)"),
        ("/encode_truncate?q=hello",          "Server truncates to 10 characters"),
        # POST body
        ("/form",                             "Form POST (application/x-www-form-urlencoded)"),
        ("/json",                             "JSON POST body"),
        # Stored XSS simulation (submit then view)
        ("/stored/submit",                    "Stored XSS: submit a comment (POST)"),
        ("/stored/view",                      "Stored XSS: view all comments (separate render)"),
        # CSP testing
        ("/csp_unsafe_inline?q=hello",        "Has CSP with unsafe-inline (XSS still possible)"),
        ("/csp_strict?q=hello",               "Has strict CSP (limits exploitability)"),
        # DOM XSS
        ("/dom_xss?q=hello",                  "DOM XSS: location.search → innerHTML (client-side only)"),
        # Control: properly escaped
        ("/safe?q=hello",                     "Jinja2 autoescaped — should NOT be flagged (negative control)"),
        # WAF variants
        ("/waf-sim?q=hello",                  "WAF: blocks all XSS keywords"),
        ("/waf-partial?q=hello",              "WAF: blocks <script> only (evasion possible)"),
        # Slow (for pause/resume testing)
        ("/slow?q=hello",                     "Slow endpoint (1.5s delay, for pause/resume testing)"),
    ]
    links = "".join(f'<li><a href="{p}">{p}</a> — {d}</li>' for p, d in endpoints)
    return page(f"<h1>XSS Lab</h1><ul>{links}</ul>")


# ---- Core context types --------------------------------------------------

@app.route("/html_text")
def html_text():
    q = request.args.get("q", "")
    return page(f"<p>You searched for: {q}</p>")


@app.route("/attribute")
def attribute():
    q = request.args.get("q", "")
    return page(f'<input type="text" name="search" value="{q}">')


@app.route("/attribute_unquoted")
def attribute_unquoted():
    q = request.args.get("q", "")
    return page(f'<input type=text name=search value={q}>')


@app.route("/attribute_event")
def attribute_event():
    q = request.args.get("q", "")
    return page(f'<button onclick="{q}">Click me</button>')


@app.route("/javascript")
def javascript():
    q = request.args.get("q", "")
    return page(f'<script>\nvar lastSearch = "{q}";\nconsole.log("search:", lastSearch);\n</script>')


@app.route("/javascript_expr")
def javascript_expr():
    q = request.args.get("q", "0")
    return page(f'<script>\nvar score = {q};\nconsole.log("score:", score);\n</script>')


@app.route("/javascript_template")
def javascript_template():
    q = request.args.get("q", "")
    return page(f'<script>\nvar greeting = `Hello, {q}!`;\nconsole.log(greeting);\n</script>')


@app.route("/url")
def url_context():
    q = request.args.get("q", "/default")
    return page(f'<a href="{q}">continue</a>')


@app.route("/css")
def css_context():
    q = request.args.get("q", "red")
    return page(f"<style>\nbody {{ color: {q}; }}\n</style>")


@app.route("/style_attr")
def style_attr():
    q = request.args.get("q", "color:red")
    return page(f'<div style="{q}">Hello</div>')


@app.route("/html_comment")
def html_comment():
    q = request.args.get("q", "")
    return page(f"<!-- last query: {q} -->")


@app.route("/svg")
def svg_context():
    q = request.args.get("q", "")
    return page(f'<svg xmlns="http://www.w3.org/2000/svg"><text>{q}</text></svg>')


# ---- Multi-parameter (parameter intelligence) ---------------------------

@app.route("/search")
def search_multi():
    q = request.args.get("q", "")
    redirect = request.args.get("redirect", "/")
    callback = request.args.get("callback", "noop")
    page_num = request.args.get("page", "1")
    body = f"""
    <p>Results for: {q}</p>
    <a href="{redirect}">Back</a>
    <script>
    var cb = "{callback}";
    var pg = {page_num};
    </script>
    """
    return page(body)


# ---- Transform/encoding variants ----------------------------------------

@app.route("/encode_html")
def encode_html():
    """SAFE: server HTML-entity-encodes output. Scanner should not report XSS."""
    import html
    q = request.args.get("q", "")
    return page(f"<p>You searched for: {html.escape(q)}</p>")


@app.route("/encode_strip")
def encode_strip():
    """Strips <script> tags only — other payloads (SVG, event handlers) get through."""
    import re as _re
    q = request.args.get("q", "")
    q = _re.sub(r"<script[^>]*>.*?</script>", "", q, flags=_re.IGNORECASE | _re.DOTALL)
    return page(f"<p>Filtered result: {q}</p>")


@app.route("/encode_truncate")
def encode_truncate():
    """Truncates input to 10 characters — most payloads are too long."""
    q = request.args.get("q", "")[:10]
    return page(f"<p>Short result: {q}</p>")


# ---- POST body ----------------------------------------------------------

@app.route("/form", methods=["GET", "POST"])
def form_context():
    if request.method == "GET":
        return page('<form method="POST"><input name="q"><button>Submit</button></form>')
    q = request.form.get("q", "")
    return page(f"<p>You submitted: {q}</p>")


@app.route("/json", methods=["POST"])
def json_context():
    data = request.get_json(silent=True) or {}
    q = data.get("q", "")
    return page(f"<p>You submitted (json): {q}</p>")


# ---- Stored XSS simulation ----------------------------------------------

@app.route("/stored/submit", methods=["GET", "POST"])
def stored_submit():
    if request.method == "GET":
        return page('<form method="POST" action="/stored/submit">'
                    '<input name="author" placeholder="Name"><br>'
                    '<textarea name="comment" placeholder="Comment"></textarea><br>'
                    '<button>Post comment</button></form>'
                    '<p><a href="/stored/view">View comments</a></p>')
    author = request.form.get("author", "Anonymous")
    comment = request.form.get("comment", "")
    _store.append({"author": author, "comment": comment})
    return page(f'<p>Comment posted. <a href="/stored/view">View all</a></p>')


@app.route("/stored/view")
def stored_view():
    """Renders stored comments without escaping — any XSS submitted via
    /stored/submit will execute here when an admin (or another user) views."""
    if not _store:
        return page('<p>No comments yet. <a href="/stored/submit">Post one</a></p>')
    items = "".join(
        f'<div class="comment"><strong>{c["author"]}</strong>: {c["comment"]}</div>'
        for c in _store
    )
    return page(f'<h2>Comments</h2>{items}<a href="/stored/submit">Post comment</a>')


@app.route("/stored/clear", methods=["POST"])
def stored_clear():
    _store.clear()
    return page("<p>Store cleared.</p>")


# ---- CSP testing --------------------------------------------------------

@app.route("/csp_unsafe_inline")
def csp_unsafe_inline():
    q = request.args.get("q", "")
    return page(
        f"<p>Search: {q}</p>",
        csp="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'"
    )


@app.route("/csp_strict")
def csp_strict():
    q = request.args.get("q", "")
    return page(
        f"<p>Search: {q}</p>",
        csp="default-src 'self'; script-src 'nonce-abc123'; object-src 'none'; base-uri 'none'"
    )


# ---- DOM XSS ------------------------------------------------------------

@app.route("/dom_xss")
def dom_xss():
    """DOM XSS: the server renders a page that unsafely reads location.search
    and writes it into the DOM client-side. The HTTP response is clean — the
    XSS only fires inside the browser."""
    return page("""
<div id="result"></div>
<script>
var params = new URLSearchParams(window.location.search);
var q = params.get('q') || '';
document.getElementById('result').innerHTML = 'You searched for: ' + q;
</script>
""")


# ---- Control: safe (negative test) -------------------------------------

@app.route("/safe")
def safe():
    from flask import render_template_string
    return render_template_string(
        "<p>You searched for: {{ q }}</p>",
        q=request.args.get("q", "")
    )


# ---- WAF variants -------------------------------------------------------

_WAF_KEYWORDS = ("<script", "onerror=", "onload=", "javascript:", "<svg", "<img")
_WAF_SCRIPT_ONLY = ("<script",)


@app.route("/waf-sim")
def waf_sim():
    q = request.args.get("q", "")
    if any(k in q.lower() for k in _WAF_KEYWORDS):
        return ("Request blocked by security policy (mod_security rule triggered)",
                403, {"X-Blocked-By": "waf-sim-modsecurity-emulator"})
    return page(f"<p>You searched for: {q}</p>")


@app.route("/waf-partial")
def waf_partial():
    """Blocks only <script> — SVG/event-handler payloads still get through.
    Tests whether the scanner correctly tries evasion variants."""
    q = request.args.get("q", "")
    if any(k in q.lower() for k in _WAF_SCRIPT_ONLY):
        return ("Blocked: <script> tags not allowed",
                403, {"X-Blocked-By": "waf-partial-script-only"})
    return page(f"<p>You searched for: {q}</p>")


# ---- Slow (pause/resume) -----------------------------------------------

@app.route("/slow")
def slow():
    time.sleep(1.5)
    q = request.args.get("q", "")
    return page(f"<p>You searched (slowly) for: {q}</p>")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
