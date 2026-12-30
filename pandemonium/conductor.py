"""Zero-LLM Deterministic `PandemoniumConductor` State Machine.

Coordinates:
- Explicit Human Budget Gate (`approved_usd > 0` required before launching any wave;
  dry-run validation and single-node diagnostic probes operate safely without launching
  the 288-agent spend run);
- Dual concurrency semaphores: high-throughput remote cloud wave vs strict
  `max_local_concurrency <= 3` semaphore for local Windows 11 / NTFS probes;
- Rule `R-04` enforcement: zero intermediate HTML deliverables generated during waves,
  emitting compact `<15 KB` SQLite rollups and a single consolidated Markdown report;
- Automatic integration of `DualInboxRouter`, `HandshakeCASStore`, `ByzantineReviewTribunal`,
  `MerkleAuditSealer`, and `ClaimIdxFailureLedger`.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import time
from typing import Any, Callable, Iterator

from .cas_store import HandshakeCASStore
from .dual_inbox import DualInboxRouter
from .harnesses import AgentTurnReceipt, UniversalHarnessAdapter
from .manifest_288 import MAX_LOCAL_CONCURRENCY_CAP, AgentNodeSpec, Tribunal288Manifest, TribunalBizantino288Planner
from .merkle_sealer import ClaimIdxFailureLedger, MerkleAuditSealer, SealedAuditReceipt
from .tribunal import ByzantineReviewTribunal


class HumanAuthorizationRequiredError(PermissionError):
    """Raised when attempting to launch a multi-agent wave without explicit `-ApprovedUsd`."""


@dataclass(frozen=True)
class WaveRollup:
    wave: int
    completed_agents: int
    failed_agents: int
    local_peak_concurrency: int
    rollup_markdown: str
    rollup_bytes: int


class PandemoniumConductor:
    """Deterministic non-LLM orchestrator for `TRIBUNAL-BIZANTINO-288`."""

    MAX_ROLLUP_BYTES = 15_360  # <15 KB Level-2 Chancellor rollup ceiling

    def __init__(
        self,
        workspace_dir: Path | str,
        *,
        manifest: Tribunal288Manifest | None = None,
        max_cloud_concurrency: int = 24,
        max_local_concurrency: int = MAX_LOCAL_CONCURRENCY_CAP,
    ) -> None:
        if max_local_concurrency > MAX_LOCAL_CONCURRENCY_CAP:
            raise ValueError(f"max_local_concurrency cannot exceed {MAX_LOCAL_CONCURRENCY_CAP}")
        self.workspace_dir = Path(workspace_dir).resolve()
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        self.manifest = manifest or TribunalBizantino288Planner.build_manifest()
        TribunalBizantino288Planner.verify_manifest_invariants(self.manifest)

        self.max_cloud_concurrency = int(max_cloud_concurrency)
        self.max_local_concurrency = int(max_local_concurrency)
        self.db_path = self.workspace_dir / "pandemonium_state.sqlite3"
        self.cas = HandshakeCASStore(self.workspace_dir / "HANDSHAKE")
        self.inbox = DualInboxRouter(self.workspace_dir / "inbox", cas_store=self.cas)
        self.tribunal = ByzantineReviewTribunal(self.workspace_dir / "tribunal.sqlite3")
        self.failure_ledger = ClaimIdxFailureLedger(self.workspace_dir / "claimidx_local.sqlite3")
        self.sealer = MerkleAuditSealer()
        self.harnesses = UniversalHarnessAdapter()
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
                CREATE TABLE IF NOT EXISTS agent_runs (
                    agent_id TEXT PRIMARY KEY,
                    wave INTEGER NOT NULL,
                    engine TEXT NOT NULL,
                    role_kind TEXT NOT NULL,
                    execution_plane TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    cas_uri TEXT,
                    elapsed_sec REAL NOT NULL,
                    error TEXT,
                    recorded_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS wave_rollups (
                    wave INTEGER PRIMARY KEY,
                    completed_agents INTEGER NOT NULL,
                    failed_agents INTEGER NOT NULL,
                    local_peak_concurrency INTEGER NOT NULL,
                    rollup_markdown TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                """
            )

    def assert_intermediate_deliverable_allowed(self, filename: str) -> None:
        """Enforce Rule R-04: intermediate wave outputs cannot generate operator HTML copies."""
        if self.manifest.disable_intermediate_html and filename.strip().lower().endswith(".html"):
            raise ValueError(f"Rule R-04 violation: intermediate HTML deliverable forbidden ({filename!r})")

    async def execute_wave(
        self,
        wave: int,
        *,
        approved_usd: float | None,
        runner_fn: Callable[[AgentNodeSpec], AgentTurnReceipt] | None = None,
    ) -> WaveRollup:
        """Execute a single wave under explicit `-ApprovedUsd` gate and dual cloud/local semaphores."""
        if approved_usd is None or approved_usd <= 0:
            raise HumanAuthorizationRequiredError(
                "Wave execution blocked: explicit operator '-ApprovedUsd' authorization is required (Rule R-03)."
            )

        wave_nodes = [n for n in self.manifest.nodes if n.wave == wave]
        wave_worst_case = sum(n.brakes.max_budget_usd for n in wave_nodes)
        if wave_worst_case > approved_usd:
            raise HumanAuthorizationRequiredError(
                f"Wave {wave} worst-case cap (${wave_worst_case:.2f}) exceeds approved_usd (${approved_usd:.2f})"
            )

        cloud_sem = asyncio.Semaphore(self.max_cloud_concurrency)
        local_sem = asyncio.Semaphore(self.max_local_concurrency)
        active_local = 0
        peak_local = 0
        lock = asyncio.Lock()

        async def _run_node(node: AgentNodeSpec) -> tuple[AgentNodeSpec, AgentTurnReceipt, str]:
            nonlocal active_local, peak_local
            sem = local_sem if node.execution_plane == "local_win11_ntfs" else cloud_sem
            async with sem:
                if node.execution_plane == "local_win11_ntfs":
                    async with lock:
                        active_local += 1
                        peak_local = max(peak_local, active_local)
                try:
                    if runner_fn is not None:
                        receipt = await asyncio.to_thread(runner_fn, node)
                    else:
                        receipt = await asyncio.to_thread(
                            self.harnesses.run_turn,
                            agent_id=node.agent_id,
                            engine=node.engine,
                            prompt_text=f"Audit assignment for {node.agent_id} ({node.trio_id})",
                            timeout_sec=float(node.brakes.timeout_sec),
                            max_turns=node.brakes.max_turns,
                            max_budget_usd=node.brakes.max_budget_usd,
                        )
                    # Out-of-band CAS write (zero LLM context tokens!)
                    ptr = self.cas.put_json(
                        {
                            "agent_id": node.agent_id,
                            "engine": node.engine,
                            "wave": node.wave,
                            "ok": receipt.ok,
                            "parsed_json": receipt.parsed_json,
                            "response_excerpt": receipt.response_text[:1024],
                        }
                    )
                    if not receipt.ok and receipt.error:
                        self.failure_ledger.record_failure(
                            tool_name=node.engine,
                            error_line=receipt.error,
                            verified_remedy="Inspect CAS error envelope and adjust prompt/timeout brake",
                        )
                    return node, receipt, ptr.uri
                finally:
                    if node.execution_plane == "local_win11_ntfs":
                        async with lock:
                            active_local -= 1

        results = await asyncio.gather(*(_run_node(n) for n in wave_nodes))
        ok_count = 0
        fail_count = 0
        lines = [f"## Wave {wave} Rollup (`{self.manifest.topology}`)"]
        now = time.time()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            for node, rec, cas_uri in results:
                if rec.ok:
                    ok_count += 1
                else:
                    fail_count += 1
                conn.execute(
                    """
                    INSERT OR REPLACE INTO agent_runs(
                        agent_id, wave, engine, role_kind, execution_plane, ok, cas_uri, elapsed_sec, error, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        node.agent_id,
                        node.wave,
                        node.engine,
                        node.role_kind,
                        node.execution_plane,
                        int(rec.ok),
                        cas_uri,
                        rec.elapsed_sec,
                        rec.error,
                        now,
                    ),
                )
                lines.append(f"- `{node.agent_id}` (`{node.engine}` / `{node.execution_plane}`): ok={rec.ok} -> `{cas_uri}`")

            raw_md = "\n".join(lines)
            encoded = raw_md.encode("utf-8")
            if len(encoded) > self.MAX_ROLLUP_BYTES:
                overflow_ptr = self.cas.put_bytes(encoded, media_type="text/markdown")
                raw_md = (
                    f"## Wave {wave} Rollup (`{self.manifest.topology}`)\n"
                    f"- Completed: `{ok_count}` | Failed: `{fail_count}` | Local Peak: `{peak_local}`\n"
                    f"- Full Rollup Pointer: `{overflow_ptr.uri}`\n"
                )
            conn.execute(
                """
                INSERT OR REPLACE INTO wave_rollups(
                    wave, completed_agents, failed_agents, local_peak_concurrency, rollup_markdown, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (wave, ok_count, fail_count, peak_local, raw_md, now),
            )
            conn.execute("COMMIT;")

        return WaveRollup(
            wave=wave,
            completed_agents=ok_count,
            failed_agents=fail_count,
            local_peak_concurrency=peak_local,
            rollup_markdown=raw_md,
            rollup_bytes=len(raw_md.encode("utf-8")),
        )

    def seal_final_consolidated_report(self, run_id: str) -> tuple[Path, SealedAuditReceipt]:
        """Emit the single consolidated Markdown report (zero intermediate HTML) + Merkle receipt."""
        with self._connect() as conn:
            rollups = conn.execute("SELECT * FROM wave_rollups ORDER BY wave ASC").fetchall()
            cas_rows = conn.execute("SELECT cas_uri FROM agent_runs WHERE cas_uri IS NOT NULL").fetchall()

        cas_shas = [str(r["cas_uri"]).split("/")[-1] for r in cas_rows]
        verdicts = self.tribunal.export_verdict_events()
        receipt_path = self.workspace_dir / f"audit_receipt_{run_id}.json"
        receipt = self.sealer.seal_wave_receipt(
            run_id=run_id,
            topology=self.manifest.topology,
            verdict_events=verdicts,
            cas_digests=cas_shas,
            output_path=receipt_path,
            ratification_receipt_untouched=True,
        )

        report_md = [
            f"# SMard Pandemonium Consolidated Audit Dossier (`{run_id}`)",
            "",
            f"- **Topology:** `{self.manifest.topology}` (`{self.manifest.total_agents}` subagents)",
            f"- **Merkle Root (SHA-256):** `{receipt.merkle_root_sha256}`",
            f"- **Verdict Events Sealed:** `{receipt.event_count}` | **CAS Blobs Sealed:** `{receipt.cas_blob_count}`",
            f"- **Sovereign Ratification Receipt Untouched:** `{receipt.ratification_receipt_untouched}`",
            "",
        ]
        for r in rollups:
            report_md.append(str(r["rollup_markdown"]))
            report_md.append("")

        final_md_path = self.workspace_dir / f"PANDEMONIUM-CONSOLIDATED-REPORT-{run_id}.md"
        final_md_path.write_text("\n".join(report_md), encoding="utf-8")
        return final_md_path, receipt
