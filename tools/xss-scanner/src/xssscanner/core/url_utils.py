"""Single source of truth for 'set this query parameter to this value in
this URL'. Originally this logic was implemented three times
(reflection_analyzer._inject_param, browser/manager._build_url, and
core/repro.build_curl) and two of the three copies had the same bug:
appending `&param=value` unconditionally instead of overwriting an existing
occurrence of `param`. For a URL like `?q=test`, that produced `?q=test&q=
<payload>` — and because most frameworks (Flask/Werkzeug included) resolve
a repeated query parameter to its *first* value, the payload was silently
never actually delivered. Consolidated here so there's exactly one
implementation to get right.
"""
from urllib.parse import urlparse, urlunparse, urlencode, parse_qs


def inject_query_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    query[param] = [value]
    new_query = urlencode(query, doseq=True)
    return urlunparse(parsed._replace(query=new_query))
