"""Out-of-Band Content-Addressed Store (HANDSHAKE/cas/<sha256>.json).

Ensures payloads above the inline envelope threshold (default 8 KiB) never traverse
LLM context windows, MCP stdio tool responses, or email/SSE bodies as raw prose.
Instead, worker wrappers write immutable blobs directly to disk and exchange
compact `cas://sha256/<64-hex>` pointers verified cryptographically on read.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any

CAS_URI_PREFIX = "cas://sha256/"
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_INLINE_MAX_BYTES = 8192


@dataclass(frozen=True)
class CasPointer:
    sha256: str
    size_bytes: int
    media_type: str

    @property
    def uri(self) -> str:
        return f"{CAS_URI_PREFIX}{self.sha256}"


class HandshakeCASStore:
    """Atomic, self-contained SHA-256 blob store for inter-agent artifact exchange."""

    def __init__(self, root_dir: Path | str, inline_max_bytes: int = DEFAULT_INLINE_MAX_BYTES) -> None:
        self.root_dir = Path(root_dir).resolve()
        self.cas_dir = self.root_dir / "cas"
        self.inbox_drop_dir = self.root_dir / "inbox_drop"
        self.inline_max_bytes = int(inline_max_bytes)
        self.cas_dir.mkdir(parents=True, exist_ok=True)
        self.inbox_drop_dir.mkdir(parents=True, exist_ok=True)

    def put_bytes(self, raw: bytes, media_type: str = "application/octet-stream") -> CasPointer:
        if not isinstance(raw, (bytes, bytearray)):
            raise TypeError("raw must be bytes")
        data = bytes(raw)
        digest = hashlib.sha256(data).hexdigest()
        ext = ".json" if "json" in media_type else (".md" if "markdown" in media_type else ".blob")
        target = self.cas_dir / f"{digest}{ext}"
        if not target.exists():
            fd, tmp_name = tempfile.mkstemp(prefix=".cas_", suffix=ext, dir=str(self.cas_dir))
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp_name, target)
            finally:
                if os.path.exists(tmp_name):
                    try:
                        os.remove(tmp_name)
                    except OSError:
                        pass
        return CasPointer(sha256=digest, size_bytes=len(data), media_type=media_type)

    def put_json(self, obj: Any) -> CasPointer:
        canonical = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return self.put_bytes(canonical, media_type="application/json")

    def resolve_path(self, uri_or_sha: str) -> Path:
        sha = uri_or_sha[len(CAS_URI_PREFIX) :] if uri_or_sha.startswith(CAS_URI_PREFIX) else uri_or_sha
        sha = sha.strip().lower()
        if not SHA256_HEX_RE.match(sha):
            raise ValueError(f"Invalid CAS SHA-256 identifier: {uri_or_sha!r}")
        for ext in (".json", ".md", ".blob"):
            candidate = (self.cas_dir / f"{sha}{ext}").resolve()
            if candidate.parent != self.cas_dir:
                raise ValueError("CAS path traversal rejected")
            if candidate.is_file():
                return candidate
        raise FileNotFoundError(f"CAS blob not found for sha256={sha}")

    def get_bytes(self, uri_or_sha: str) -> bytes:
        path = self.resolve_path(uri_or_sha)
        expected = path.stem.lower()
        data = path.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected:
            raise ValueError(f"CAS integrity violation: expected {expected}, computed {actual}")
        return data

    def get_json(self, uri_or_sha: str) -> Any:
        return json.loads(self.get_bytes(uri_or_sha).decode("utf-8"))

    def externalize_if_large(self, text: str, summary_chars: int = 240) -> dict[str, Any]:
        encoded = text.encode("utf-8")
        if len(encoded) <= self.inline_max_bytes:
            return {
                "externalized": False,
                "inline_text": text,
                "cas_uri": None,
                "size_bytes": len(encoded),
            }
        ptr = self.put_bytes(encoded, media_type="text/markdown")
        return {
            "externalized": True,
            "inline_text": text[:summary_chars] + f" ... [externalized -> {ptr.uri}]",
            "cas_uri": ptr.uri,
            "size_bytes": ptr.size_bytes,
        }
