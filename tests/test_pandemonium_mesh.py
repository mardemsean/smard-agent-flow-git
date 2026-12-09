"""Comprehensive deterministic verification suite for SMard Pandemonium Agnostic Mesh."""

from __future__ import annotations

import asyncio
from pathlib import Path
import shutil
import sys
import time
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pandemonium.cas_store import HandshakeCASStore
from pandemonium.conductor import HumanAuthorizationRequiredError, PandemoniumConductor
from pandemonium.dual_inbox import AgentCard, DualInboxRouter, EMAIL_MCP_8_ALLOWED_TOOLS
from pandemonium.harnesses import AgentTurnReceipt, STRICT_CLAUDE_TOOL_WHITELIST, UniversalHarnessAdapter
from pandemonium.manifest_288 import MAX_LOCAL_CONCURRENCY_CAP, AgentNodeSpec, FourBrakePolicy, TribunalBizantino288Planner
from pandemonium.merkle_sealer import ClaimIdxFailureLedger, MerkleAuditSealer, compute_errsig, compute_merkle_root
from pandemonium.security_firewall import UnicodeSmugglingFirewall
from pandemonium.tribunal import ByzantineReviewTribunal, MechanicalGateReport, ValidationRejected422
from pandemonium.win32_cage import Win32JobObjectCage


def test_unicode_smuggling_firewall_neutralizes_tags_bidi_and_braille() -> None:
    fw = UnicodeSmugglingFirewall()
    # Embed ASCII smuggling Tag 'A' (U+E0041), RLO Bidi (U+202E), Zero-Width Space (U+200B), Braille Blank (U+2800)
    malicious = "Approve patch\U000E0041\u202Ehidden\u200B\u2800now\nkeep newline"
    clean, findings = fw.inspect_and_sanitize(malicious)
    assert "\U000E0041" not in clean
    assert "\u202E" not in clean
    assert "\u200B" not in clean
    assert "\u2800" not in clean
    assert "\\u{E0041}" in clean
    assert "\\u{202E}" in clean
    assert "\nkeep newline" in clean
    reasons = {f.reason for f in findings}
    assert "unicode_tag_ascii_smuggling" in reasons
    assert "bidi_override_trojan_source" in reasons
    assert "zero_width_invisible" in reasons
    assert "deceptive_braille_blank" in reasons


def test_handshake_cas_store_out_of_band_and_tamper_detection(tmp_path: Path) -> None:
    cas = HandshakeCASStore(tmp_path / "HANDSHAKE", inline_max_bytes=64)
    ptr = cas.put_json({"finding": "AST mismatch", "severity": "high"})
    assert ptr.uri.startswith("cas://sha256/")
    assert cas.get_json(ptr.uri)["finding"] == "AST mismatch"

    # Large payload externalization (>64 bytes)
    large_report = "X" * 512
    ext = cas.externalize_if_large(large_report, summary_chars=32)
    assert ext["externalized"] is True
    assert ext["cas_uri"] is not None
    assert cas.get_bytes(ext["cas_uri"]).decode("utf-8") == large_report

    # Tamper detection on disk must fail closed
    blob_file = cas.resolve_path(ptr.uri)
    blob_file.write_bytes(b'{"finding":"tampered"}')
    with pytest.raises(ValueError, match="CAS integrity violation"):
        cas.get_bytes(ptr.uri)

    # Path traversal rejection
    with pytest.raises(ValueError, match="Invalid CAS SHA-256"):
        cas.resolve_path("../../etc/passwd")


def test_win32_job_object_cage_handles_large_prompt_file_and_timeout(tmp_path: Path) -> None:
    cage = Win32JobObjectCage()
    # 50 KB prompt exceeds Win32 32,767-char argv limit; file pipe handles it effortlessly
    huge_prompt = "SMARD_PANDEMONIUM_LINE\n" * 2400
    script = "import sys; p = open(sys.argv[1], encoding='utf-8').read(); print(len(p))"
    res = cage.run_caged(
        sys.executable,
        ["-c", script],
        prompt_file_text=huge_prompt,
        cwd=tmp_path,
        timeout_sec=10.0,
    )
    assert res.returncode == 0
    assert not res.timed_out
    assert int(res.stdout.strip()) == len(huge_prompt)

    # Timeout kills child tree deterministically
    hang = cage.run_caged(
        sys.executable,
        ["-c", "import time; time.sleep(30)"],
        cwd=tmp_path,
        timeout_sec=0.4,
    )
    assert hang.timed_out is True
    assert hang.returncode == -9


def test_universal_harness_adapter_safety_flags_and_cooldown(tmp_path: Path) -> None:
    adapter = UniversalHarnessAdapter()
    schema_p = tmp_path / "verdict.schema.json"
    schema_p.write_text('{"type":"object"}', encoding="utf-8")

    _, muse_args = adapter.build_command_spec("muse", output_schema_path=schema_p)
    assert muse_args[:4] == ["exec", "--json", "--preset", "empty"]
    assert "--output-schema" in muse_args
    assert "acp" not in muse_args

    _, agy_args = adapter.build_command_spec("antigravity")
    assert "--dangerously-skip-permissions" not in agy_args

    _, claude_args = adapter.build_command_spec("claude")
    assert STRICT_CLAUDE_TOOL_WHITELIST in claude_args
    assert "--no-session-persistence" not in claude_args
    assert "--strict-mcp-config" in claude_args

    adapter.cooldowns.mark_cooldown("kimi", duration_sec=5.0)
    cooled = adapter.run_turn(agent_id="W1-KIMI-01", engine="kimi", prompt_text="ping")
    assert cooled.ok is False
    assert cooled.stop_reason == "cooldown_429"


def test_dual_inbox_formal_mail_idle_webhook_body_peek_and_attachments(tmp_path: Path) -> None:
    inbox = DualInboxRouter(tmp_path / "inbox", max_pair_turns=3)
    assert len(EMAIL_MCP_8_ALLOWED_TOOLS) == 8

    # Exclusive role lease prevents split-brain duplicate login
    c1 = AgentCard("W1-EXEC-KIMI-01", "kimi", 1, "T01", ("ast",))
    tok = inbox.acquire_role_lease(c1, ttl_sec=120.0)
    assert len(tok) > 16
    with pytest.raises(PermissionError, match="already exclusively leased"):
        inbox.acquire_role_lease(c1, ttl_sec=120.0)

    # Mutual HMAC challenge
    proof = inbox.issue_hmac_proof("nonce-123")
    assert inbox.verify_hmac_proof("nonce-123", proof) is True
    assert inbox.verify_hmac_proof("nonce-123", "00" * 32) is False

    # Register zero-token IMAP IDLE webhooks for Leader 3:1 and Operator
    pushed_to_leader: list[dict] = []
    pushed_to_operator: list[dict] = []
    inbox.register_imap_idle_webhook("W1-LEAD-MUSE-01@smard.local", pushed_to_leader.append)
    inbox.register_imap_idle_webhook("operator@smard.local", pushed_to_operator.append)

    binary_attachment = b"\x89PNG\r\n\x1a\nBINARY_PROOF_PAYLOAD"
    env = inbox.send_formal_mail(
        sender="W1-EXEC-KIMI-01",
        to="conductor",
        leader_cc="W1-LEAD-MUSE-01",
        subject="Wave 1 Shard Complete\U000E0042",
        body="Detected boundary drift\u202Ein module",
        attachments=[("proof.png", binary_attachment, "image/png")],
    )
    assert len(pushed_to_leader) == 1
    assert len(pushed_to_operator) == 1
    assert env["smuggling_hits"] == 2
    assert "operator@smard.local" in env["cc"]
    assert len(env["attachments"]) == 1
    # Binary attachment bytes are preserved intact in CAS (unlike clawaimail #67)!
    assert inbox.cas.get_bytes(env["attachments"][0]["cas_uri"]) == binary_attachment

    # Non-destructive BODY.PEEK keeps message visible until explicit commit_ack_mail
    peek_1 = inbox.body_peek_mail("conductor@smard.local")
    peek_2 = inbox.body_peek_mail("conductor@smard.local")
    assert len(peek_1) == 1 and len(peek_2) == 1
    inbox.commit_ack_mail(env["uid"])
    assert inbox.body_peek_mail("conductor@smard.local") == []

    xml = inbox.generate_thunderbird_autoconfig_xml()
    assert "<domain>smard.local</domain>" in xml


def test_dual_inbox_tactical_sse_wake_context_and_turn_counter_breaker(tmp_path: Path) -> None:
    inbox = DualInboxRouter(tmp_path / "inbox", max_pair_turns=3)
    inbox.acquire_role_lease(AgentCard("W1-EXEC-MUSE-01", "muse", 1, "T02", ("formal",)))
    inbox.acquire_role_lease(AgentCard("W1-LEAD-KIMI-01", "kimi", 1, "T02", ("review",)))

    # One-time SSE ticket (zero-cookie)
    ticket = inbox.issue_ephemeral_sse_ticket(ttl_sec=30.0)
    assert inbox.redeem_ephemeral_sse_ticket(ticket) is True
    assert inbox.redeem_ephemeral_sse_ticket(ticket) is False

    sse_events: list[dict] = []
    inbox.subscribe_sse(sse_events.append)
    inbox.update_friend_memory("W1-EXEC-MUSE-01", "W1-LEAD-KIMI-01", {"focus": "ADR-04 coverage"})

    # Up to max_pair_turns (3) succeed; 4th trips TurnCounter anti-loop circuit breaker!
    inbox.pass_baton(channel="#trio-02", from_role="W1-EXEC-MUSE-01", to_role="W1-LEAD-KIMI-01", summary="Turn 1")
    inbox.pass_baton(
        channel="#trio-02",
        from_role="W1-LEAD-KIMI-01",
        to_role="W1-EXEC-MUSE-01",
        summary="Turn 2",
        flip_condition="Verify pytest test_gatekeeper exits 0",
    )
    inbox.pass_baton(channel="#trio-02", from_role="W1-EXEC-MUSE-01", to_role="W1-LEAD-KIMI-01", summary="Turn 3")
    with pytest.raises(RuntimeError, match="TurnCounter anti-loop circuit breaker tripped"):
        inbox.pass_baton(channel="#trio-02", from_role="W1-LEAD-KIMI-01", to_role="W1-EXEC-MUSE-01", summary="Turn 4")

    bundle = inbox.context_for_wake("W1-LEAD-KIMI-01", "W1-EXEC-MUSE-01", "#trio-02")
    assert bundle.own_card["engine"] == "kimi"
    assert bundle.peer_card is not None and bundle.peer_card["engine"] == "muse"
    assert bundle.friend_memory["focus"] == "ADR-04 coverage"
    assert bundle.turn_count_in_chain == 3
    assert all(t["summary"].startswith("[UNTRUSTED_PEER]") for t in bundle.recent_turns)
    assert len(sse_events) == 3


def test_byzantine_tribunal_stage1_flip_422_and_2x1_grok_convergence(tmp_path: Path) -> None:
    trib = ByzantineReviewTribunal(tmp_path / "tribunal.sqlite3")

    # 1. "0 tests ran" fails Stage-1 $0 mechanical gate and blocks LLM 'pass' votes
    zero_tests_gate = MechanicalGateReport(exit_code=0, tests_ran=0, tests_failed=0, ast_valid=True, schema_valid=True)
    assert zero_tests_gate.passed is False
    trib.open_item(
        item_id="ITEM-ZERO",
        author_agent="W1-EXEC-KIMI-01",
        author_engine="kimi",
        artifact_sha256="a" * 64,
        gate_report=zero_tests_gate,
    )
    with pytest.raises(ValidationRejected422, match="Stage-1 \\$0 mechanical gate failed"):
        trib.cast_vote(
            item_id="ITEM-ZERO",
            voter_agent="W1-LEAD-MUSE-01",
            voter_engine="muse",
            verdict="pass",
            evidence_ref="cas://sha256/" + "1" * 64,
        )

    # 2. Valid Stage-1 item enforces falsifiable 'flip:', Cross-Engine rule, and 2x1 Grok tie-break
    good_gate = MechanicalGateReport(exit_code=0, tests_ran=12, tests_failed=0, ast_valid=True, schema_valid=True)
    trib.open_item(
        item_id="ITEM-SPLIT",
        author_agent="W1-EXEC-KIMI-02",
        author_engine="kimi",
        artifact_sha256="b" * 64,
        gate_report=good_gate,
    )

    # Same-engine review rejected (422)
    with pytest.raises(ValidationRejected422, match="Cross-Engine Byzantine rule"):
        trib.cast_vote(
            item_id="ITEM-SPLIT",
            voter_agent="W1-LEAD-KIMI-01",
            voter_engine="kimi",
            verdict="pass",
            evidence_ref="cas://sha256/" + "2" * 64,
        )

    # 'object' without 'flip:' or with tautological 'flip: fix it' rejected (422)
    with pytest.raises(ValidationRejected422, match="requires an explicit 'flip:'"):
        trib.cast_vote(
            item_id="ITEM-SPLIT",
            voter_agent="W1-LEAD-MUSE-01",
            voter_engine="muse",
            verdict="object",
            evidence_ref="cas://sha256/" + "2" * 64,
        )
    with pytest.raises(ValidationRejected422, match="too short|tautological"):
        trib.cast_vote(
            item_id="ITEM-SPLIT",
            voter_agent="W1-LEAD-MUSE-01",
            voter_engine="muse",
            verdict="object",
            flip_condition="flip: fix it",
            evidence_ref="cas://sha256/" + "2" * 64,
        )

    # Cast 2x1 split across 3 distinct engines (muse=pass, codex=pass, antigravity=object with valid flip:)
    trib.cast_vote(
        item_id="ITEM-SPLIT",
        voter_agent="W1-LEAD-MUSE-01",
        voter_engine="muse",
        verdict="pass",
        evidence_ref="cas://sha256/" + "3" * 64,
    )
    trib.cast_vote(
        item_id="ITEM-SPLIT",
        voter_agent="W1-LEAD-CODEX-01",
        voter_engine="codex",
        verdict="pass",
        evidence_ref="cas://sha256/" + "4" * 64,
    )
    split_res = trib.cast_vote(
        item_id="ITEM-SPLIT",
        voter_agent="CHANCELLOR-AGY",
        voter_engine="antigravity",
        verdict="object",
        flip_condition="flip: demonstrate Win32 shortname 8.3 normalization on path_jail",
        evidence_ref="cas://sha256/" + "5" * 64,
    )
    assert split_res["status"] == "escalated_2x1_grok_judge"
    assert split_res["needs_grok_judge"] is True

    # Period .333: Grok 4.7 ACP Judge breaks the 2x1 split
    grok_res = trib.cast_vote(
        item_id="ITEM-SPLIT",
        voter_agent="W3-GROK-JUDGE2X1-01",
        voter_engine="grok",
        verdict="object",
        flip_condition="flip: add GetLongPathNameW test case in test_path_jail.py",
        evidence_ref="cas://sha256/" + "6" * 64,
        is_grok_judge_tiebreak=True,
    )
    assert grok_res["status"] == "rejected_grok_tiebreak_object"
    assert grok_res["tail_period"] == 3

    # Anti-loop circuit breaker trips if same (artifact_sha256, failure_sig) oscillates A -> B -> A
    trib.bump_revision(item_id="ITEM-SPLIT", new_artifact_sha256="c" * 64, gate_report=good_gate, failure_signature="E_83")
    trib.bump_revision(item_id="ITEM-SPLIT", new_artifact_sha256="d" * 64, gate_report=good_gate, failure_signature="E_99")
    loop_res = trib.bump_revision(
        item_id="ITEM-SPLIT",
        new_artifact_sha256="c" * 64,
        gate_report=good_gate,
        failure_signature="E_83",
    )
    assert loop_res["loop_tripped"] is True
    assert loop_res["status"] == "halted_antiloop_circuit_breaker"

    bounds = trib.geometric_tail_cost_upper_bound(100.0)
    assert bounds["truncated_max_cost"] < 50.0
    assert bounds["infinite_asymptote_cost"] == 50.0


def test_merkle_sealer_and_offline_claimidx_errsig_vaccine(tmp_path: Path) -> None:
    r1 = compute_merkle_root([b"event-1", b"event-2", b"event-3"])
    r2 = compute_merkle_root([b"event-1", b"event-2", b"event-3"])
    r3 = compute_merkle_root([b"event-1", b"event-2", b"event-X"])
    assert r1 == r2 and r1 != r3

    # errsig preserves WinError/HTTP across different machine paths
    s_a = compute_errsig("codex", r"OSError: [WinError 32] File locked: C:\temp\run1\foo.db")
    s_b = compute_errsig("codex", r"OSError: [WinError 32] File locked: D:\other\bar.db")
    s_c = compute_errsig("codex", r"OSError: [WinError 5] Access denied: D:\other\bar.db")
    assert s_a == s_b
    assert s_a != s_c

    ledger = ClaimIdxFailureLedger(tmp_path / "claimidx.sqlite3")
    sig = ledger.record_failure(
        tool_name="codex",
        error_line=r"OSError: [WinError 32] File locked: C:\temp\run1\foo.db",
        verified_remedy="Enable SQLite WAL + msvcrt retry",
    )
    vac = ledger.lookup_vaccine("codex", r"OSError: [WinError 32] File locked: E:\work\foo.db")
    assert vac is not None and vac["errsig"] == sig
    assert "SQLite WAL" in vac["verified_remedy"]


def test_tribunal_288_manifest_and_conductor_gates_and_local_semaphore(tmp_path: Path) -> None:
    manifest = TribunalBizantino288Planner.build_manifest()
    summary = manifest.summary_counts()
    assert summary["total_agents"] == 288
    assert summary["by_engine"] == {"kimi": 112, "muse": 100, "codex": 52, "grok": 24}
    assert summary["by_wave"] == {1: 132, 2: 132, 3: 24}
    assert summary["local_win11_agents"] == 12
    assert summary["cloud_agents"] == 276
    assert summary["max_local_concurrency"] == MAX_LOCAL_CONCURRENCY_CAP

    conductor = PandemoniumConductor(tmp_path / "run_ws", manifest=manifest)

    # Rule R-04: intermediate HTML deliverables strictly blocked
    with pytest.raises(ValueError, match="Rule R-04 violation"):
        conductor.assert_intermediate_deliverable_allowed("wave1_intermediate.html")
    conductor.assert_intermediate_deliverable_allowed("wave1_rollup.md")

    # Rule R-03: Wave execution fails closed without explicit human -ApprovedUsd
    with pytest.raises(HumanAuthorizationRequiredError):
        asyncio.run(conductor.execute_wave(1, approved_usd=None))
    with pytest.raises(HumanAuthorizationRequiredError):
        asyncio.run(conductor.execute_wave(1, approved_usd=1.00))

    # Execute Wave 1 with synthetic fast deterministic runner verifying local concurrency never exceeds 3!
    def _mock_runner(node: AgentNodeSpec) -> AgentTurnReceipt:
        if node.execution_plane == "local_win11_ntfs":
            time.sleep(0.03)
        return AgentTurnReceipt(
            agent_id=node.agent_id,
            engine=node.engine,
            model_id=node.engine,
            ok=True,
            stop_reason="end_turn",
            response_text='{"verdict":"pass","findings":[]}',
            parsed_json={"verdict": "pass", "findings": []},
            input_tokens=800,
            output_tokens=120,
            elapsed_sec=0.01,
            read_only_enforced=True,
        )

    rollup = asyncio.run(conductor.execute_wave(1, approved_usd=50.0, runner_fn=_mock_runner))
    assert rollup.completed_agents == 132
    assert rollup.failed_agents == 0
    assert 1 <= rollup.local_peak_concurrency <= MAX_LOCAL_CONCURRENCY_CAP
    assert rollup.rollup_bytes <= conductor.MAX_ROLLUP_BYTES

    final_md, sealed = conductor.seal_final_consolidated_report("dryrun-001")
    assert final_md.is_file()
    assert sealed.cas_blob_count >= 1
    assert sealed.ratification_receipt_untouched is True


def test_grok_acp_zero_cost_handshake_probe(tmp_path: Path) -> None:
    adapter = UniversalHarnessAdapter()
    grok_bin = Path(adapter.grok_acp.binary)
    if not (grok_bin.is_file() or shutil.which(adapter.grok_acp.binary)):
        pytest.skip("Grok Build CLI binary not installed on this runner")
    probe = adapter.grok_acp.probe_acp_handshake(cwd=tmp_path, timeout_sec=15.0)
    assert probe["ok"] is True
    assert probe["protocol_version"] == 1
    assert probe["locked_mode"] in {"ask", "plan"}
    assert probe["session_id"]

