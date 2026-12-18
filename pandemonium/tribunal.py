"""Byzantine Adversarial Review Tribunal & Repeating-Decimal Tail Convergence Engine.

Enforces the five coherence locks that unify six heterogeneous engines into one sovereign organism:
- [T1] Stage-1 `$0` Mechanical Gate Authority: zero tests run (`tests_ran == 0`), non-zero exit
  code, weakened assertions (`weakened_tests_detected`), or schema failure mechanically vetoes
  any LLM `pass` vote (even unanimous 3x0 or apex Judge).
- [T2] Falsifiable `flip:` Objection Rule (`mcp-review-board` #06): any `object` vote MUST supply
  a non-tautological `flip:` condition (>12 chars, naming a concrete check/artifact/invariant)
  or is rejected with status code `422`.
- [T3] Revision Inertia (`bump_revision`): changing a single byte of the target artifact SHA-256
  invalidates stale votes while preserving the append-only `verdict_events` audit trail.
- [T4] `AntiLoopCircuitBreaker`: `O(1)` SHA-256 state-cycle detector preventing `A <-> B` ping-pong.
- [T5] Repeating-Decimal Tail Convergence (`Sigma_{k=1}^{3} (1/3)^k <= 0.5 * C0`):
  * Period 1 (`.3` = `1/3`): Stage-1 `$0` mechanical filter + anti-loop check;
  * Period 2 (`.33` = `1/9`): Cross-engine `flip:` objection & revision pass;
  * Period 3 (`.333` = `1/27`): `2x1` Byzantine Split escalation to Grok 4.7 ACP (`mode='ask'`),
    hard-truncated at `k <= 3` turns.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Iterator

TAUTOLOGICAL_PATTERNS = (
    re.compile(r"^\s*(it\s+works|all\s+tests\s+passed|looks\s+good|lgtm|fix\s+it|make\s+it\s+better)\s*\.?\s*$", re.I),
)


class ValidationRejected422(ValueError):
    """Raised when an adversarial vote violates deterministic tribunal rules (HTTP 422 equivalent)."""


@dataclass(frozen=True)
class MechanicalGateReport:
    exit_code: int
    tests_ran: int
    tests_failed: int
    ast_valid: bool
    schema_valid: bool
    weakened_tests_detected: bool = False

    @property
    def passed(self) -> bool:
        # "0 tests ran" never approves (dotpals testout invariant)!
        return (
            self.exit_code == 0
            and self.tests_ran > 0
            and self.tests_failed == 0
            and self.ast_valid
            and self.schema_valid
            and not self.weakened_tests_detected
        )


class AntiLoopCircuitBreaker:
    """Detects repeated state hashes or `A <-> B` oscillation in O(1) per transition."""

    def __init__(self) -> None:
        self._seen_by_item: dict[str, list[str]] = {}

    def record_and_check(self, item_id: str, artifact_sha256: str, failure_signature: str) -> bool:
        """Return True if oscillation/loop is detected (breaker tripped), False otherwise."""
        digest = hashlib.sha256(f"{artifact_sha256}:{failure_signature}".encode("utf-8")).hexdigest()[:16]
        history = self._seen_by_item.setdefault(item_id, [])
        if digest in history:
            history.append(digest)
            return True
        history.append(digest)
        return False


def validate_flip_condition(flip_condition: str | None) -> str:
    if flip_condition is None:
        raise ValidationRejected422("422: 'object' verdict requires an explicit 'flip:' condition")
    cleaned = flip_condition.strip()
    if cleaned.lower().startswith("flip:"):
        cleaned = cleaned[5:].strip()
    if len(cleaned) < 15:
        raise ValidationRejected422("422: 'flip:' condition is too short to be mechanically falsifiable")
    for pat in TAUTOLOGICAL_PATTERNS:
        if pat.match(cleaned):
            raise ValidationRejected422(f"422: tautological 'flip:' condition rejected: {cleaned!r}")
    return cleaned


class ByzantineReviewTribunal:
    """SQLite WAL adversarial review board with Repeating-Decimal Tail convergence."""

    MAX_TAIL_PERIODS = 3

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.breaker = AntiLoopCircuitBreaker()
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS review_items (
                    item_id TEXT PRIMARY KEY,
                    author_agent TEXT NOT NULL,
                    author_engine TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    stage1_passed INTEGER NOT NULL,
                    tail_period INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS verdict_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    item_id TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    tail_period INTEGER NOT NULL,
                    voter_agent TEXT NOT NULL,
                    voter_engine TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    flip_condition TEXT,
                    evidence_ref TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                """
            )

    def open_item(
        self,
        *,
        item_id: str,
        author_agent: str,
        author_engine: str,
        artifact_sha256: str,
        gate_report: MechanicalGateReport,
    ) -> dict[str, Any]:
        status = "open_for_review" if gate_report.passed else "vetoed_stage1_mechanical"
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO review_items(
                    item_id, author_agent, author_engine, revision,
                    artifact_sha256, stage1_passed, tail_period, status, updated_at
                ) VALUES (?, ?, ?, 1, ?, ?, 1, ?, ?)
                """,
                (item_id, author_agent, author_engine, artifact_sha256, int(gate_report.passed), status, now),
            )
        return {
            "item_id": item_id,
            "revision": 1,
            "tail_period": 1,
            "stage1_passed": gate_report.passed,
            "status": status,
        }

    def bump_revision(
        self,
        *,
        item_id: str,
        new_artifact_sha256: str,
        gate_report: MechanicalGateReport,
        failure_signature: str = "",
    ) -> dict[str, Any]:
        loop_tripped = self.breaker.record_and_check(item_id, new_artifact_sha256, failure_signature)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute("SELECT * FROM review_items WHERE item_id = ?", (item_id,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK;")
                raise KeyError(f"Unknown review item: {item_id!r}")
            new_rev = int(row["revision"]) + 1
            next_period = min(int(row["tail_period"]) + 1, self.MAX_TAIL_PERIODS)
            if loop_tripped:
                status = "halted_antiloop_circuit_breaker"
            elif not gate_report.passed:
                status = "vetoed_stage1_mechanical"
            else:
                status = "open_for_review"
            conn.execute(
                """
                UPDATE review_items
                SET revision = ?, artifact_sha256 = ?, stage1_passed = ?, tail_period = ?, status = ?, updated_at = ?
                WHERE item_id = ?
                """,
                (new_rev, new_artifact_sha256, int(gate_report.passed), next_period, status, time.time(), item_id),
            )
            conn.execute("COMMIT;")
        return {
            "item_id": item_id,
            "revision": new_rev,
            "tail_period": next_period,
            "loop_tripped": loop_tripped,
            "status": status,
        }

    def cast_vote(
        self,
        *,
        item_id: str,
        voter_agent: str,
        voter_engine: str,
        verdict: str,
        evidence_ref: str,
        flip_condition: str | None = None,
        is_grok_judge_tiebreak: bool = False,
    ) -> dict[str, Any]:
        norm_verdict = verdict.strip().lower()
        if norm_verdict not in ("pass", "object"):
            raise ValidationRejected422(f"422: verdict must be 'pass' or 'object', got {verdict!r}")
        if not evidence_ref or len(evidence_ref.strip()) < 6:
            raise ValidationRejected422("422: vote requires a concrete evidence_ref (CAS URI or file:line)")

        cleaned_flip: str | None = None
        if norm_verdict == "object":
            cleaned_flip = validate_flip_condition(flip_condition)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            item = conn.execute("SELECT * FROM review_items WHERE item_id = ?", (item_id,)).fetchone()
            if item is None:
                conn.execute("ROLLBACK;")
                raise KeyError(f"Unknown review item: {item_id!r}")
            if voter_agent == item["author_agent"]:
                conn.execute("ROLLBACK;")
                raise ValidationRejected422("422: reviewer !== assignee rule forbids self-approval")
            if not is_grok_judge_tiebreak and voter_engine == item["author_engine"]:
                conn.execute("ROLLBACK;")
                raise ValidationRejected422(
                    f"422: Cross-Engine Byzantine rule forbids same-engine review ({voter_engine})"
                )
            if norm_verdict == "pass" and not bool(item["stage1_passed"]):
                conn.execute("ROLLBACK;")
                raise ValidationRejected422(
                    "422: Stage-1 $0 mechanical gate failed; no LLM or Judge may cast 'pass'"
                )

            rev = int(item["revision"])
            period = 3 if is_grok_judge_tiebreak else int(item["tail_period"])
            conn.execute(
                """
                INSERT INTO verdict_events(
                    item_id, revision, tail_period, voter_agent, voter_engine,
                    verdict, flip_condition, evidence_ref, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item_id,
                    rev,
                    period,
                    voter_agent,
                    voter_engine,
                    norm_verdict,
                    cleaned_flip,
                    evidence_ref.strip(),
                    time.time(),
                ),
            )
            resolution = self._evaluate_revision_locked(conn, item_id, rev, is_grok_judge_tiebreak, norm_verdict)
            conn.execute("COMMIT;")
        return resolution

    def _evaluate_revision_locked(
        self,
        conn: sqlite3.Connection,
        item_id: str,
        revision: int,
        is_grok_judge_tiebreak: bool,
        latest_verdict: str,
    ) -> dict[str, Any]:
        if is_grok_judge_tiebreak:
            final_status = "converged_grok_tiebreak_pass" if latest_verdict == "pass" else "rejected_grok_tiebreak_object"
            conn.execute(
                "UPDATE review_items SET tail_period = 3, status = ?, updated_at = ? WHERE item_id = ?",
                (final_status, time.time(), item_id),
            )
            return {"item_id": item_id, "revision": revision, "tail_period": 3, "status": final_status, "needs_grok_judge": False}

        rows = conn.execute(
            "SELECT voter_engine, verdict FROM verdict_events WHERE item_id = ? AND revision = ?",
            (item_id, revision),
        ).fetchall()
        # Latest vote per distinct engine in the current revision
        by_engine: dict[str, str] = {}
        for r in rows:
            by_engine[str(r["voter_engine"])] = str(r["verdict"])

        passes = sum(1 for v in by_engine.values() if v == "pass")
        objects = sum(1 for v in by_engine.values() if v == "object")
        total = len(by_engine)
        needs_grok = False
        status = "open_for_review"

        if total >= 3:
            if objects == 0 and passes >= 3:
                status = "converged_3x0_pass"
            elif passes == 0 and objects >= 3:
                status = "rejected_3x0_object"
            else:
                # 2x1 or 1x2 Byzantine Split -> escalate to Period .333 (Grok 4.7 ACP Judge)!
                status = "escalated_2x1_grok_judge"
                needs_grok = True
            conn.execute(
                "UPDATE review_items SET status = ?, tail_period = ?, updated_at = ? WHERE item_id = ?",
                (status, 3 if needs_grok else 2, time.time(), item_id),
            )

        return {
            "item_id": item_id,
            "revision": revision,
            "distinct_engines": total,
            "passes": passes,
            "objects": objects,
            "status": status,
            "needs_grok_judge": needs_grok,
        }

    def export_verdict_events(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT event_id, item_id, revision, tail_period, voter_agent, voter_engine,
                       verdict, flip_condition, evidence_ref, created_at
                FROM verdict_events ORDER BY event_id ASC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def geometric_tail_cost_upper_bound(primary_wave_cost: float, max_periods: int = MAX_TAIL_PERIODS) -> dict[str, float]:
        """Compute exact truncated and infinite repeating-decimal tail bounds `Sigma (1/3)^k`."""
        if primary_wave_cost < 0:
            raise ValueError("primary_wave_cost must be non-negative")
        truncated_ratio = sum((1.0 / 3.0) ** k for k in range(1, max_periods + 1))
        infinite_ratio = 0.5  # (1/3) / (1 - 1/3) = 0.5
        return {
            "truncated_ratio": round(truncated_ratio, 6),
            "infinite_asymptote_ratio": infinite_ratio,
            "truncated_max_cost": round(primary_wave_cost * truncated_ratio, 6),
            "infinite_asymptote_cost": round(primary_wave_cost * infinite_ratio, 6),
        }
