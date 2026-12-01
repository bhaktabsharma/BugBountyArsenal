"""Builds a copy-pasteable reproduction command for a test case's confirmed
payload. Kept as a standalone module (rather than a method on ScanEngine)
so both the engine and the reporting package can use it without a
circular/cross-layer import.
"""
import json as _json
from .models import TestCase, ParamLocation
from .url_utils import inject_query_param


def build_curl(tc: TestCase) -> str | None:
    if not tc.payload_used:
        return None
    if tc.location == ParamLocation.QUERY:
        url = inject_query_param(tc.target.url, tc.parameter, tc.payload_used)
        return f"curl -s '{url}'"
    if tc.location == ParamLocation.FORM:
        return f"curl -s -X POST '{tc.target.url}' --data-urlencode '{tc.parameter}={tc.payload_used}'"
    if tc.location == ParamLocation.JSON_BODY:
        body = dict(tc.target.body_template or {})
        body[tc.parameter] = tc.payload_used
        return f"curl -s -X POST '{tc.target.url}' -H 'Content-Type: application/json' -d '{_json.dumps(body)}'"
    return None
