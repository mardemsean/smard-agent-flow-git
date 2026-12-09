"""Merkle Audit Receipt Sealer & Offline `errsig` Failure-Vaccine Ledger.

Implements the permanent append-only memory tail (`.3333... -> 1`):
1. Domain-separated RFC 6962 SHA-256 Merkle tree over all `verdict_events` and CAS digests,
   avoiding hardcoded symmetric HMAC secrets (`mergelock` defect avoided);
2. Offline SQLite FTS5 `errsig` failure ledger (`CLAIMIDX_COMMONS=0`) preserving exact
   `WinError`, `Errno`, and `HTTP` status tokens while normalizing volatile hex/paths so
   subsequent waves inherit automatic immunity against previously paid failure signatures.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Iterator, Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

VOLATILE_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"']+|/tmp/[^\s\"']+")
VOLATILE_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]{6,}\b")
PRESERVED_CODE_RE = re.compile(r"\b(WinError\s+\d+|Errno\s+\d+|HTTP\s+[1-5]\d{2})\b", re.I)


def compute_merkle_root(leaves: Sequence[bytes]) -> str:
    """Compute deterministic RFC 6962 domain-separated SHA-256 Merkle root."""
    if not leaves:
        return hashlib.sha256(b"").hexdigest()
    level = [hashlib.sha256(LEAF_PREFIX + leaf).digest() for leaf in leaves]
    while len(level) > 1:
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            if idx + 1 < len(level):
                combined = hashlib.sha256(NODE_PREFIX + level[idx] + level[idx + 1]).digest()
            else:
                combined = level[idx]
            next_level.append(combined)
        level = next_level
    return level[0].hex()


def compute_errsig(tool_name: str, error_line: str) -> str:
    """Compute normalized failure signature preserving WinError / Errno / HTTP status codes."""
    preserved = [m.group(1).upper() for m in PRESERVED_CODE_RE.finditer(error_line)]
    scrubbed = VOLATILE_PATH_RE.sub("<PATH>", error_line.strip())
    scrubbed = VOLATILE_HEX_RE.sub("<ADDR>", scrubbed)
    canonical = f"{tool_name.strip().lower()}|{'+'.join(preserved)}|{' '.join(scrubbed.lower().split())}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class SealedAuditReceipt:
    run_id: str
    topology: str
    merkle_root_sha256: str
    event_count: int
    cas_blob_count: int
    ratification_receipt_untouched: bool
    sealed_at_utc: float
    payload_sha256: str


class MerkleAuditSealer:
    """Seals wave verdict events and CAS blobs into an immutable Merkle receipt."""

    def seal_wave_receipt(
        self,
        *,
        run_id: str,
        topology: str,
        verdict_events: Sequence[dict[str, Any]],
        cas_digests: Sequence[str],
        output_path: Path | str,
        ratification_receipt_untouched: bool = True,
    ) -> SealedAuditReceipt:
        leaves: list[bytes] = []
        for ev in verdict_events:
            canonical_ev = json.dumps(ev, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
            leaves.append(canonical_ev)
        for sha in sorted(set(cas_digests)):
            leaves.append(f"cas:{sha}".encode("utf-8"))

        root_hex = compute_merkle_root(leaves)
        now = time.time()
        envelope = {
            "schema": "smard-pandemonium-audit-receipt/v1",
            "run_id": run_id,
            "topology": topology,
            "merkle_root_sha256": root_hex,
            "event_count": len(verdict_events),
            "cas_blob_count": len(set(cas_digests)),
            "ratification_receipt_untouched": bool(ratification_receipt_untouched),
            "sealed_at_utc": now,
        }
        canonical_payload = json.dumps(envelope, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload_sha = hashlib.sha256(canonical_payload).hexdigest()
        envelope["payload_sha256"] = payload_sha

        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(envelope, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return SealedAuditReceipt(
            run_id=run_id,
            topology=topology,
            merkle_root_sha256=root_hex,
            event_count=len(verdict_events),
            cas_blob_count=len(set(cas_digests)),
            ratification_receipt_untouched=bool(ratification_receipt_untouched),
            sealed_at_utc=now,
            payload_sha256=payload_sha,
        )


class ClaimIdxFailureLedger:
    """100% local offline (`CLAIMIDX_COMMONS=0`) SQLite FTS5 failure-signature vaccine store."""

    def __init__(self, db_path: Path | str) -> None:
        if os.environ.get("CLAIMIDX_COMMONS", "0") not in ("0", "false", "False", ""):
            raise PermissionError("External commons sharing is strictly disabled for sovereign operation")
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS failure_claims (
                    errsig TEXT PRIMARY KEY,
                    tool_name TEXT NOT NULL,
                    sample_error TEXT NOT NULL,
                    verified_remedy TEXT NOT NULL,
                    occurrences INTEGER NOT NULL DEFAULT 1,
                    updated_at REAL NOT NULL
                );
                CREATE VIRTUAL TABLE IF NOT EXISTS failure_claims_fts USING fts5(
                    errsig UNINDEXED,
                    tool_name,
                    sample_error,
                    verified_remedy
                );
                """
            )

    def record_failure(self, *, tool_name: str, error_line: str, verified_remedy: str) -> str:
        sig = compute_errsig(tool_name, error_line)
        now = time.time()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            existing = conn.execute("SELECT occurrences FROM failure_claims WHERE errsig = ?", (sig,)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE failure_claims
                    SET occurrences = occurrences + 1, verified_remedy = ?, updated_at = ?
                    WHERE errsig = ?
                    """,
                    (verified_remedy, now, sig),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO failure_claims(errsig, tool_name, sample_error, verified_remedy, occurrences, updated_at)
                    VALUES (?, ?, ?, ?, 1, ?)
                    """,
                    (sig, tool_name, error_line, verified_remedy, now),
                )
                conn.execute(
                    "INSERT INTO failure_claims_fts(errsig, tool_name, sample_error, verified_remedy) VALUES (?, ?, ?, ?)",
                    (sig, tool_name, error_line, verified_remedy),
                )
            conn.execute("COMMIT;")
        return sig

    def lookup_vaccine(self, tool_name: str, error_line: str) -> dict[str, Any] | None:
        sig = compute_errsig(tool_name, error_line)
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM failure_claims WHERE errsig = ?", (sig,)).fetchone()
        return dict(row) if row else None
