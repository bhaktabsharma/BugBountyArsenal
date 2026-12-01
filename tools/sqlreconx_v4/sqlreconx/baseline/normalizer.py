import re


class ResponseNormalizer:
    def normalize(self, text: str, content_type: str = "") -> str:
        # Remove UUIDs
        text = re.sub(
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
            "UUID", text, flags=re.IGNORECASE,
        )
        # Remove ISO timestamps
        text = re.sub(
            r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b",
            "ISO_DATE", text,
        )
        # Remove CSRF tokens
        text = re.sub(r'csrf[_-]?token["\s]*[:=]["\s]*[^"&\s]+', "CSRF_TOKEN", text, flags=re.IGNORECASE)
        # Remove Unix timestamps
        text = re.sub(r"\b\d{10,13}\b", "TIMESTAMP", text)
        # Remove session IDs in cookies / URLs
        text = re.sub(r"PHPSESSID=[^;\s&]+", "PHPSESSID=SESSION", text)
        text = re.sub(r"JSESSIONID=[^;\s&]+", "JSESSIONID=SESSION", text)
        # Normalize nonces
        text = re.sub(r'nonce="[^"]+"', 'nonce="NONCE"', text)
        return text
