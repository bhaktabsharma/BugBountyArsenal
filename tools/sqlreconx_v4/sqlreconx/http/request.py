from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
import json
import re


@dataclass
class ParsedRequest:
    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[bytes] = None
    content_type: str = ""
    params: Dict[str, List[str]] = field(default_factory=dict)   # GET query params
    post_params: Dict[str, str] = field(default_factory=dict)    # POST form params
    json_body: Optional[Dict] = None                              # JSON body
    xml_body: Optional[str] = None                               # XML body
    fragment: str = ""

    @classmethod
    def from_url(
        cls,
        url: str,
        method: str = "GET",
        headers: Optional[Dict] = None,
        body: Optional[bytes] = None,
    ) -> "ParsedRequest":
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        clean = urlunparse(parsed._replace(query="", fragment=""))
        headers = headers or {}
        ct = headers.get("content-type", headers.get("Content-Type", ""))

        post_params = {}
        json_body = None
        xml_body = None

        if body:
            body_str = body.decode("utf-8", errors="replace")
            if "application/json" in ct:
                try:
                    json_body = json.loads(body_str)
                except Exception:
                    pass
            elif "application/xml" in ct or "text/xml" in ct:
                xml_body = body_str
            elif "application/x-www-form-urlencoded" in ct or not ct:
                pq = parse_qs(body_str, keep_blank_values=True)
                post_params = {k: v[0] for k, v in pq.items()}

        return cls(
            method=method.upper(),
            url=clean,
            headers=headers,
            body=body,
            content_type=ct,
            params=qs,
            post_params=post_params,
            json_body=json_body,
            xml_body=xml_body,
            fragment=parsed.fragment,
        )

    # ------------------------------------------------------------------ #
    #  URL query param injection
    # ------------------------------------------------------------------ #
    def build_url(self, param: str, value: str) -> str:
        new_params = {k: v.copy() for k, v in self.params.items()}
        new_params[param] = [value]
        query = urlencode(new_params, doseq=True)
        return urlunparse(urlparse(self.url)._replace(query=query, fragment=""))

    # ------------------------------------------------------------------ #
    #  POST form-encoded body injection
    # ------------------------------------------------------------------ #
    def build_post_body(self, param: str, value: str) -> bytes:
        new_params = dict(self.post_params)
        new_params[param] = value
        return urlencode(new_params).encode()

    # ------------------------------------------------------------------ #
    #  JSON body injection
    # ------------------------------------------------------------------ #
    def build_json_body(self, param: str, value: str) -> bytes:
        if not self.json_body:
            return b"{}"
        new_body = dict(self.json_body)
        # Support nested keys like "user.id"
        keys = param.split(".")
        d = new_body
        for k in keys[:-1]:
            d = d.setdefault(k, {})
        d[keys[-1]] = value
        return json.dumps(new_body).encode()

    # ------------------------------------------------------------------ #
    #  XML body injection
    # ------------------------------------------------------------------ #
    def build_xml_body(self, param: str, value: str) -> bytes:
        if not self.xml_body:
            return b""
        # Simple tag value replacement
        new_xml = re.sub(
            rf"(<{re.escape(param)}>)(.*?)(</{re.escape(param)}>)",
            rf"\g<1>{value}\g<3>",
            self.xml_body,
            flags=re.DOTALL,
        )
        return new_xml.encode()

    # ------------------------------------------------------------------ #
    #  Header injection helper
    # ------------------------------------------------------------------ #
    def build_headers_with_injection(self, header: str, value: str) -> Dict[str, str]:
        new_headers = dict(self.headers)
        new_headers[header] = value
        return new_headers

    def all_get_params(self) -> List[str]:
        return list(self.params.keys())

    def all_post_params(self) -> List[str]:
        return list(self.post_params.keys())

    def all_json_keys(self) -> List[str]:
        if not self.json_body:
            return []
        keys = []
        self._flatten_keys(self.json_body, "", keys)
        return keys

    def all_xml_tags(self) -> List[str]:
        if not self.xml_body:
            return []
        return re.findall(r"<([a-zA-Z_][a-zA-Z0-9_]*)>", self.xml_body)

    def _flatten_keys(self, obj: Any, prefix: str, out: List[str]):
        if isinstance(obj, dict):
            for k, v in obj.items():
                full = f"{prefix}.{k}" if prefix else k
                out.append(full)
                self._flatten_keys(v, full, out)
