"""Python governance hash surface."""

import hashlib


# r[impl gov.python.hash]
def canonical_sha256(text: str) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:32]
