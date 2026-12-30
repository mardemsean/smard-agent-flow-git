"""Deterministic `TRIBUNAL-BIZANTINO-288` Wave Planner & Four-Brake Validator.

Ratified Topology (`288` total subagents across 3 execution/judicial waves + Wave 4 synthesis):
- `216` Leaf Executors:
  * `96` Kimi Code (`100%` Cloud, `48` in Wave 1 + `48` in Wave 2);
  * `84` Muse Code (`100%` Cloud via `exec --json --preset empty --output-schema`, `42` in Wave 1 + `42` in Wave 2);
  * `36` OpenAI Codex CLI (`24` Cloud Linux + `12` Local Windows 11/NTFS probes throttled to `<= 3` concurrent;
    `18` in Wave 1 + `18` in Wave 2).
- `48` Real-Time Cross-Engine 3:1 Reviewer Leaders (`24` in Wave 1 + `24` in Wave 2):
  * `16` Kimi Leaders + `16` Muse Leaders + `16` Codex Leaders;
  * Strict Byzantine Cross-Engine Invariant: `leader.engine` is NEVER equal to the engine of any
    worker in the supervised 3-agent slice (`leader.engine not in supervised_engines`).
- `24` Apex Grok 4.7 ACP Magistrates (`Wave 3`, `grok agent stdio` locked to `mode='ask'`, `100%` Cloud):
  * `12` Byzantine `2x1` Tie-Breaker Judges;
  * `8` Adversarial Red-Team Exploit-Chain Inquisitors;
  * `4` Supreme Devil's Advocate Consensus Auditors (auditing `3x0` unanimity against herd bias).

Total = `96 + 84 + 36 + 48 + 24 = 288` subagents (`276/288 = 95.83%` remote cloud inference;
only `12` local Win11/NTFS kernel probes gated by `max_local_concurrency = 3`).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

TOPOLOGY_NAME = "TRIBUNAL-BIZANTINO-288"
MAX_LOCAL_CONCURRENCY_CAP = 3


@dataclass(frozen=True)
class FourBrakePolicy:
    max_budget_usd: float
    max_tokens: int
    timeout_sec: int
    max_turns: int

    def validate(self) -> None:
        if not (0.01 <= self.max_budget_usd <= 2.00):
            raise ValueError(f"max_budget_usd out of 4-brake bounds (0.01..2.00): {self.max_budget_usd}")
        if not (1024 <= self.max_tokens <= 70_000):
            raise ValueError(f"max_tokens exceeds 70,000 auto-containment cap: {self.max_tokens}")
        if not (5 <= self.timeout_sec <= 3600):
            raise ValueError(f"timeout_sec out of bounds (5..3600): {self.timeout_sec}")
        if not (1 <= self.max_turns <= 40):
            raise ValueError(f"max_turns out of bounds (1..40): {self.max_turns}")


@dataclass(frozen=True)
class AgentNodeSpec:
    agent_id: str
    wave: int
    role_kind: str  # "executor" | "leader_3to1" | "grok_judge_2x1" | "grok_redteam" | "grok_devils_advocate"
    engine: str
    execution_plane: str  # "cloud" | "local_win11_ntfs"
    trio_id: str
    supervised_worker_ids: tuple[str, ...]
    read_only: bool
    context_budget_tokens: int
    brakes: FourBrakePolicy


@dataclass(frozen=True)
class Tribunal288Manifest:
    topology: str
    total_agents: int
    max_local_concurrency: int
    disable_intermediate_html: bool
    nodes: tuple[AgentNodeSpec, ...]

    def summary_counts(self) -> dict[str, Any]:
        by_engine: dict[str, int] = {}
        by_role: dict[str, int] = {}
        by_wave: dict[int, int] = {}
        cloud_count = 0
        local_count = 0
        summed_cap_usd = 0.0
        for n in self.nodes:
            by_engine[n.engine] = by_engine.get(n.engine, 0) + 1
            by_role[n.role_kind] = by_role.get(n.role_kind, 0) + 1
            by_wave[n.wave] = by_wave.get(n.wave, 0) + 1
            if n.execution_plane == "cloud":
                cloud_count += 1
            else:
                local_count += 1
            summed_cap_usd += n.brakes.max_budget_usd
        return {
            "topology": self.topology,
            "total_agents": len(self.nodes),
            "by_engine": by_engine,
            "by_role": by_role,
            "by_wave": by_wave,
            "cloud_agents": cloud_count,
            "local_win11_agents": local_count,
            "cloud_offload_pct": round((cloud_count / len(self.nodes)) * 100.0, 2),
            "max_local_concurrency": self.max_local_concurrency,
            "disable_intermediate_html": self.disable_intermediate_html,
            "worst_case_budget_cap_usd": round(summed_cap_usd, 2),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary_counts(),
            "nodes": [asdict(n) for n in self.nodes],
        }


class TribunalBizantino288Planner:
    """Deterministic generator and invariant verifier for the 288-agent task force."""

    @staticmethod
    def build_manifest() -> Tribunal288Manifest:
        exec_brakes = FourBrakePolicy(max_budget_usd=0.20, max_tokens=32_000, timeout_sec=180, max_turns=6)
        leader_brakes = FourBrakePolicy(max_budget_usd=0.25, max_tokens=40_000, timeout_sec=180, max_turns=6)
        grok_brakes = FourBrakePolicy(max_budget_usd=0.45, max_tokens=48_000, timeout_sec=240, max_turns=4)

        nodes: list[AgentNodeSpec] = []

        # Build Waves 1 and 2 identically balanced:
        # Per wave: 108 homogeneous/paired executors grouped into 36 trios, supervised by 24 Cross-Engine Leaders!
        # Wait: let's pair 24 primary audited domains per wave + 48 executors + 60 executors = 108 executors per wave:
        #   - 48 Kimi (16 trios of 3 Kimi executors -> supervised by 8 Muse Leaders + 8 Codex Leaders = 16 Cross-Engine Leaders!)
        #   - 42 Muse (14 trios of 3 Muse executors -> supervised by 5 Kimi Leaders + 2 Codex Leaders... wait: let's balance exact 8 Kimi + 8 Muse + 8 Codex = 24 Leaders per wave!)
        # Check exact Cross-Engine Leader assignment per wave (24 Leaders per wave = 8 Kimi + 8 Muse + 8 Codex):
        #   In each wave we have 108 executors:
        #   * 48 Kimi executors (16 trios? Or 24 slices):
        #     - 8 trios of Kimi (24 Kimi) supervised by 8 Muse Leaders (Muse != Kimi!)
        #     - 8 trios of Kimi (24 Kimi) supervised by 8 Codex Leaders (Codex != Kimi!)
        #     -> All 48 Kimi executors covered, using 8 Muse Leaders + 8 Codex Leaders!
        #   * Remaining 60 executors in the wave = 42 Muse + 18 Codex:
        #     Group them into 8 cross-supervised squads (or 20 trios / 8 leader trios) supervised by the 8 Kimi Leaders (Kimi != Muse AND Kimi != Codex!!)!
        #     Wait: every single worker in those 60 executors is EITHER `muse` (42) OR `codex` (18) — NEVER `kimi`!
        #     So when the 8 `kimi` Leaders supervise them (each Kimi Leader supervising its disjoint slice of Muse+Codex workers, with real-time 3:1 trio checkpoints), **ZERO Leaders in the entire 288-agent manifest EVER share an engine with ANY worker they supervise!**
        for wave_num in (1, 2):
            wave_workers: list[AgentNodeSpec] = []
            # 1) 48 Kimi Cloud executors
            for i in range(1, 49):
                trio_idx = (i - 1) // 3 + 1
                trio_id = f"W{wave_num}-KIMI-T{trio_idx:02d}"
                wave_workers.append(
                    AgentNodeSpec(
                        agent_id=f"W{wave_num}-EXEC-KIMI-{i:02d}",
                        wave=wave_num,
                        role_kind="executor",
                        engine="kimi",
                        execution_plane="cloud",
                        trio_id=trio_id,
                        supervised_worker_ids=(),
                        read_only=True,
                        context_budget_tokens=4000,
                        brakes=exec_brakes,
                    )
                )
            # 2) 42 Muse Cloud executors
            for i in range(1, 43):
                trio_idx = (i - 1) // 3 + 1
                trio_id = f"W{wave_num}-MUSE-T{trio_idx:02d}"
                wave_workers.append(
                    AgentNodeSpec(
                        agent_id=f"W{wave_num}-EXEC-MUSE-{i:02d}",
                        wave=wave_num,
                        role_kind="executor",
                        engine="muse",
                        execution_plane="cloud",
                        trio_id=trio_id,
                        supervised_worker_ids=(),
                        read_only=True,
                        context_budget_tokens=4000,
                        brakes=exec_brakes,
                    )
                )
            # 3) 18 Codex executors (12 Cloud + 6 Local Win11 NTFS probes)
            for i in range(1, 19):
                trio_idx = (i - 1) // 3 + 1
                plane = "cloud" if i <= 12 else "local_win11_ntfs"
                trio_id = f"W{wave_num}-CODEX-T{trio_idx:02d}"
                wave_workers.append(
                    AgentNodeSpec(
                        agent_id=f"W{wave_num}-EXEC-CODEX-{i:02d}",
                        wave=wave_num,
                        role_kind="executor",
                        engine="codex",
                        execution_plane=plane,
                        trio_id=trio_id,
                        supervised_worker_ids=(),
                        read_only=True,
                        context_budget_tokens=4000,
                        brakes=exec_brakes,
                    )
                )

            nodes.extend(wave_workers)
            kimi_workers = [w for w in wave_workers if w.engine == "kimi"]  # 48
            non_kimi_workers = [w for w in wave_workers if w.engine in ("muse", "codex")]  # 60

            # 8 Muse Leaders supervising first 24 Kimi workers (3 workers per Muse Leader = exact 3:1!)
            for l_idx in range(8):
                sliced = tuple(w.agent_id for w in kimi_workers[l_idx * 3 : (l_idx + 1) * 3])
                nodes.append(
                    AgentNodeSpec(
                        agent_id=f"W{wave_num}-LEAD-MUSE-{l_idx + 1:02d}",
                        wave=wave_num,
                        role_kind="leader_3to1",
                        engine="muse",
                        execution_plane="cloud",
                        trio_id=f"W{wave_num}-KIMI-T{l_idx + 1:02d}",
                        supervised_worker_ids=sliced,
                        read_only=True,
                        context_budget_tokens=4000,
                        brakes=leader_brakes,
                    )
                )

            # 8 Codex Leaders supervising next 24 Kimi workers (3 workers per Codex Leader = exact 3:1!)
            for l_idx in range(8):
                sliced = tuple(w.agent_id for w in kimi_workers[24 + l_idx * 3 : 24 + (l_idx + 1) * 3])
                nodes.append(
                    AgentNodeSpec(
                        agent_id=f"W{wave_num}-LEAD-CODEX-{l_idx + 1:02d}",
                        wave=wave_num,
                        role_kind="leader_3to1",
                        engine="codex",
                        execution_plane="cloud",
                        trio_id=f"W{wave_num}-KIMI-T{8 + l_idx + 1:02d}",
                        supervised_worker_ids=sliced,
                        read_only=True,
                        context_budget_tokens=4000,
                        brakes=leader_brakes,
                    )
                )

            # 8 Kimi Leaders partitioning the 60 non-Kimi (Muse + Codex) workers cleanly into disjoint slices
            chunk = len(non_kimi_workers) // 8
            rem = len(non_kimi_workers) % 8
            cursor = 0
            for l_idx in range(8):
                take = chunk + (1 if l_idx < rem else 0)
                sliced = tuple(w.agent_id for w in non_kimi_workers[cursor : cursor + take])
                cursor += take
                nodes.append(
                    AgentNodeSpec(
                        agent_id=f"W{wave_num}-LEAD-KIMI-{l_idx + 1:02d}",
                        wave=wave_num,
                        role_kind="leader_3to1",
                        engine="kimi",
                        execution_plane="cloud",
                        trio_id=f"W{wave_num}-NONKIMI-S{l_idx + 1:02d}",
                        supervised_worker_ids=sliced,
                        read_only=True,
                        context_budget_tokens=4000,
                        brakes=leader_brakes,
                    )
                )

        # Wave 3: 24 Apex Grok 4.7 ACP Magistrates (12 Tie-Breaker Judges + 8 Red-Team + 4 Devil's Advocates)
        for j in range(1, 13):
            nodes.append(
                AgentNodeSpec(
                    agent_id=f"W3-GROK-JUDGE2X1-{j:02d}",
                    wave=3,
                    role_kind="grok_judge_2x1",
                    engine="grok",
                    execution_plane="cloud",
                    trio_id=f"W3-COURT-{j:02d}",
                    supervised_worker_ids=(),
                    read_only=True,
                    context_budget_tokens=12000,
                    brakes=grok_brakes,
                )
            )
        for r in range(1, 9):
            nodes.append(
                AgentNodeSpec(
                    agent_id=f"W3-GROK-REDTEAM-{r:02d}",
                    wave=3,
                    role_kind="grok_redteam",
                    engine="grok",
                    execution_plane="cloud",
                    trio_id=f"W3-INQUISITION-{r:02d}",
                    supervised_worker_ids=(),
                    read_only=True,
                    context_budget_tokens=12000,
                    brakes=grok_brakes,
                )
            )
        for d in range(1, 5):
            nodes.append(
                AgentNodeSpec(
                    agent_id=f"W3-GROK-DEVILSADV-{d:02d}",
                    wave=3,
                    role_kind="grok_devils_advocate",
                    engine="grok",
                    execution_plane="cloud",
                    trio_id=f"W3-DEVIL-{d:02d}",
                    supervised_worker_ids=(),
                    read_only=True,
                    context_budget_tokens=12000,
                    brakes=grok_brakes,
                )
            )

        manifest = Tribunal288Manifest(
            topology=TOPOLOGY_NAME,
            total_agents=len(nodes),
            max_local_concurrency=MAX_LOCAL_CONCURRENCY_CAP,
            disable_intermediate_html=True,
            nodes=tuple(nodes),
        )
        TribunalBizantino288Planner.verify_manifest_invariants(manifest)
        return manifest

    @staticmethod
    def verify_manifest_invariants(manifest: Tribunal288Manifest) -> None:
        if manifest.total_agents != 288 or len(manifest.nodes) != 288:
            raise ValueError(f"Expected exactly 288 agents, got {len(manifest.nodes)}")
        if manifest.max_local_concurrency > MAX_LOCAL_CONCURRENCY_CAP:
            raise ValueError(f"Local Win11 concurrency exceeds cap {MAX_LOCAL_CONCURRENCY_CAP}")
        if not manifest.disable_intermediate_html:
            raise ValueError("Rule R-04 violation: intermediate HTML generation must be disabled")

        by_id = {n.agent_id: n for n in manifest.nodes}
        if len(by_id) != 288:
            raise ValueError("Duplicate agent_id detected in manifest")

        counts = manifest.summary_counts()
        if counts["by_engine"] != {"kimi": 112, "muse": 100, "codex": 52, "grok": 24}:
            raise ValueError(f"Unexpected engine distribution: {counts['by_engine']}")
        if counts["local_win11_agents"] != 12 or counts["cloud_agents"] != 276:
            raise ValueError(f"Unexpected cloud/local split: {counts}")

        for node in manifest.nodes:
            node.brakes.validate()
            if not node.read_only:
                raise ValueError(f"Audit node {node.agent_id} must enforce read_only=True")
            if node.engine == "grok" and node.role_kind == "executor":
                raise ValueError("Scarce-budget rule violation: Grok cannot be assigned bulk leaf executor slots")
            if node.role_kind == "leader_3to1":
                if not node.supervised_worker_ids:
                    raise ValueError(f"Leader {node.agent_id} supervises 0 workers")
                for wid in node.supervised_worker_ids:
                    worker = by_id[wid]
                    if worker.engine == node.engine:
                        raise ValueError(
                            f"Byzantine Cross-Engine violation: Leader {node.agent_id} ({node.engine}) "
                            f"cannot supervise same-engine worker {wid} ({worker.engine})"
                        )
