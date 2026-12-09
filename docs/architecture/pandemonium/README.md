# SMard Pandemonium Agnostic Multi-Agent Mesh (`TRIBUNAL-BIZANTINO-288`)

## 1. Purpose and Architectural Invariants

`pandemonium` is a 100% self-contained, zero-dependency Python 3.11+ orchestration package implementing the sovereign **SMard Pandemonium Agnostic Mesh** across six heterogeneous agent runtimes (**Kimi Code**, **Muse Code**, **OpenAI Codex CLI**, **Grok Build CLI 2.0.15 ACP**, **Google Antigravity**, and **Claude Code**).

All internal paths resolve strictly relative to `Path(__file__).resolve()` or explicit workspace directories (`RULES.md` R11 — 100% Self-Contained Worktree Rule), with zero external SaaS relays and zero hardcoded host usernames.

### Seven Physical Coherence Guarantees

| Failure Mode | Physical / Cryptographic Control | Module |
| :--- | :--- | :--- |
| **Context Snowball (`>400k` tokens)** | Zero-LLM SQLite WAL state machine (`<15 KB` wave rollups) + out-of-band `HANDSHAKE/cas/<sha256>` blobs (`>8 KB` never traverse LLM context) | `conductor.py`, `cas_store.py` |
| **Inbox Polling Token Burn** | Dual Local Inbox: RFC 5322 + non-destructive `BODY.PEEK` + `IMAP IDLE` reactive webhook push + live zero-cookie SSE `#t=<ticket>` feed | `dual_inbox.py` |
| **Inter-Agent Prompt Smuggling** | Deterministic `UnicodeSmugglingFirewall` escaping Unicode Tags (`U+E0000..U+E007F`), Bidi overrides, zero-width controls, and Braille blanks | `security_firewall.py` |
| **Orphan Subprocess Trees & Win32 `32 KB` `argv` Limit** | `Win32JobObjectCage` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) + UTF-8 `--prompt-file` / closed `STDIN` (`stdin.close()`) + `.cmd` shim resolution | `win32_cage.py` |
| **Herd Bias & Same-Vendor Blind Spots** | Blind Wave-1 isolation + strict Byzantine Cross-Engine 3:1 supervision (`leader.engine != worker.engine` across all 48 Reviewer Leaders) | `manifest_288.py`, `tribunal.py` |
| **Unfalsifiable Review Ping-Pong** | Stage-1 `$0` mechanical gate (`0 tests ran` never passes) + HTTP `422` rejection of `object` votes without a checkable `flip:` clause + `bump_revision` | `tribunal.py` |
| **Infinite Revision Loops vs. Forensic Amnesia** | **Repeating-Decimal Tail Convergence** ($\sum_{k=1}^{3} (1/3)^k \le 0.5 \cdot C_0$): `TurnCounter <= 3` + `AntiLoopCircuitBreaker` + Grok 4.7 ACP (`mode='ask'`) tie-break + RFC 6962 Merkle SHA-256 receipt & offline `errsig` vaccine ledger (`CLAIMIDX_COMMONS=0`) | `tribunal.py`, `merkle_sealer.py` |

---

## 2. `TRIBUNAL-BIZANTINO-288` Topology Summary

- **Total Fleet:** `288` read-only audit subagents across 3 execution/judicial waves + Wave 4 deterministic sealing:
  - **Wave 1 (`132` agents):** `48` Kimi Cloud + `42` Muse Cloud (`exec --json --preset empty --output-schema`) + `18` Codex (`12` Cloud + `6` Local Windows 11/NTFS probes gated by `max_local_concurrency = 3`) + `24` Cross-Engine 3:1 Leaders (`8` Muse + `8` Codex + `8` Kimi).
  - **Wave 2 (`132` agents):** `48` Kimi Cloud + `42` Muse Cloud + `18` Codex (`12` Cloud + `6` Local Windows 11/NTFS probes gated by `max_local_concurrency = 3`) + `24` Cross-Engine 3:1 Leaders.
  - **Wave 3 (`24` Apex Grok 4.7 ACP Magistrates, `grok agent stdio` locked to `mode='ask'`):** `12` Byzantine `2x1` Tie-Breaker Judges + `8` Adversarial Red-Team Inquisitors + `4` Supreme Devil's Advocates.
- **Compute Split:** `276 / 288` (`95.83%`) remote cloud compute; `12` local Windows 11 / NTFS probes throttled to `<= 3` concurrent processes.
- **Spend & Approval Gate:** Wave execution fails closed with `HumanAuthorizationRequiredError` unless explicit operator `approved_usd > 0` covering the wave's worst-case 4-brake ceiling is supplied. Intermediate HTML deliverables are blocked in code (`Rule R-04`).

---

## 3. C4 Container Flow (12-Node Overview)

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    OP["Operator Authority"] --> COND["Conductor 0-LLM"]
    COND --> MAIL["Formal Mail IDLE"]
    COND --> SSE["Tactical SSE Hub"]
    COND --> CAS["HANDSHAKE CAS"]
    COND --> W1["Wave 1: 132 Agents"]
    W1 --> W2["Wave 2: 132 Agents"]
    W2 --> TRIB["Tribunal flip: 422"]
    TRIB --> GROK["Wave 3: 24 Grok ACP"]
    GROK --> SEAL["Merkle + errsig"]
    SEAL --> DOC["1 Consolidated MD"]
```
