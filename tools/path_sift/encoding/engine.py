"""
encoding/engine.py – Complete transformation engine with 14 encoding types.
"""
from urllib.parse import quote

def _plain(s): return s
def _url(s): return s.replace("/", "%2F").replace("\\", "%5C")
def _double_url(s): return s.replace("/", "%252F").replace("\\", "%255C")
def _triple_url(s): return s.replace("/", "%25252F").replace("\\", "%25255C")
def _mixed(s):
    result, n = [], 0
    for ch in s:
        if ch in "/\\":
            n += 1
            result.append("%2F" if n % 2 == 0 else ch)
        else:
            result.append(ch)
    return "".join(result)
def _unicode(s): return s.replace("/", "%c0%af").replace("\\", "%c1%9c")
def _unicode_alt(s): return s.replace("/", "%ef%bc%8f")
def _mixed_slash(s): return s.replace("/", "\x00BACK\x00").replace("\\", "/").replace("\x00BACK\x00", "\\")
def _percent_dots(s): return s.replace(".", "%2E")
def _full_url(s): return quote(s, safe="")
def _full_double_url(s): return quote(quote(s, safe=""), safe="")
def _html_entity(s): return s.replace("/", "&#47;").replace("\\", "&#92;").replace(".", "&#46;")
def _backslash_url(s): return s.replace("\\", "%5C")
def _dot_encoded(s): return s.replace(".", "%252E")
def _tab_newline(s): return s.replace(" ", "%09")

ENCODING_TRANSFORMS = {
    "plain": _plain,
    "url": _url,
    "double_url": _double_url,
    "triple_url": _triple_url,
    "mixed": _mixed,
    "unicode": _unicode,
    "unicode_alt": _unicode_alt,
    "mixed_slash": _mixed_slash,
    "percent": _percent_dots,
    "full_url": _full_url,
    "full_double_url": _full_double_url,
    "html_entity": _html_entity,
    "backslash_url": _backslash_url,
    "dot_encoded": _dot_encoded,
    "tab_newline": _tab_newline,
}

DEFAULT_ENCODINGS = ["plain", "url", "double_url", "mixed"]
EXTENDED_ENCODINGS = list(ENCODING_TRANSFORMS.keys())

def generate_variants(payload: str, enabled_encodings: list) -> list:
    seen, variants = set(), []
    for enc_name in enabled_encodings:
        fn = ENCODING_TRANSFORMS.get(enc_name)
        if not fn:
            continue
        try:
            transformed = fn(payload)
        except Exception:
            continue
        if transformed in seen:
            continue
        seen.add(transformed)
        variants.append({"value": transformed, "transformation": enc_name, "original": payload})
    return variants

def generate_null_byte_variants(payload: str) -> list:
    variants = []
    for suffix in ["%00", "%00.php", "%00.jpg", "%00.html", "%00.txt"]:
        variants.append({"value": payload + suffix, "transformation": f"null_{suffix}", "original": payload})
    return variants

def load_payloads_file(path: str) -> list:
    payloads = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                payloads.append(line)
    return payloads

def load_default_payloads() -> list:
    import os
    path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "payloads", "default.txt")
    try:
        return load_payloads_file(path)
    except FileNotFoundError:
        return []
