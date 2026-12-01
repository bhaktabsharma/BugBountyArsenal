import urllib.parse


class Encoder:
    @staticmethod
    def urlencode(payload: str) -> str:
        return urllib.parse.quote(payload, safe="")

    @staticmethod
    def double_urlencode(payload: str) -> str:
        return urllib.parse.quote(urllib.parse.quote(payload, safe=""), safe="")

    @staticmethod
    def hex_encode(payload: str) -> str:
        return "0x" + payload.encode().hex()

    @staticmethod
    def char_encode(payload: str) -> str:
        return ",".join([f"CHAR({ord(c)})" for c in payload])

    @staticmethod
    def unicode_encode(payload: str) -> str:
        return "".join([f"%u{ord(c):04x}" for c in payload])

    @staticmethod
    def html_encode(payload: str) -> str:
        return "".join([f"&#{ord(c)};" for c in payload])

    @staticmethod
    def inline_comment(payload: str) -> str:
        """Insert /**/ between SQL keywords to bypass simple WAFs."""
        keywords = ["SELECT", "UNION", "AND", "OR", "WHERE", "FROM", "INSERT", "UPDATE", "DELETE", "DROP"]
        for kw in keywords:
            payload = payload.replace(kw, f"/**/{kw}/**/")
        return payload

    @staticmethod
    def apply_encodings(payload: str, encodings: list) -> str:
        for enc in encodings:
            if enc == "url":
                payload = Encoder.urlencode(payload)
            elif enc == "double_url":
                payload = Encoder.double_urlencode(payload)
            elif enc == "hex":
                payload = Encoder.hex_encode(payload)
            elif enc == "char":
                payload = Encoder.char_encode(payload)
            elif enc == "unicode":
                payload = Encoder.unicode_encode(payload)
            elif enc == "html":
                payload = Encoder.html_encode(payload)
            elif enc == "comment":
                payload = Encoder.inline_comment(payload)
        return payload
