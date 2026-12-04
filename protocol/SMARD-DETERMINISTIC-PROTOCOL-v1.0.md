<!-- doc-audience: human, preserve-voice -->
# SMARD-DETERMINISTIC-PROTOCOL-v1.0 — Controlled Remediation Technical Proposal

- **Canonical Identifier:** `SMARD-DETERMINISTIC-PROTOCOL-v1.0` *(controlled remediation proposal prepared for independent audit and sovereign Operator review)*
- **Repository and Remediation Branch:** `mardemsean/smard-agent-flow-git` (`remediate/smard-deterministic-protocol-v1`, branched cleanly from `a2f7595ae4e314c27903638939b290a6af8186c8`)
- **Current Commitment State:** `awaiting response` *(technical proposal only; no agent holds authority to ratify, promote, or activate this specification, per `RULES.md` R3 and `DOCUMENTARY-RATIFICATION.md`)*
- **Exclusive Sovereign Authority:** Professor Sean Mardem (`@mardemsean`)
- **Historical Research Reference:** Exploratory benchmark archive (`296` files) preserved unchanged at commit `cba8a647d229d08ee4648e208cfc304e6e23f516` and indexed in [EXP-0001](../docs/explorations/EXP-0001-lulaby-benchmark-archive.md).

---

## Art. 1 — Scope, Deterministic Gate Contract, and Non-Ratification by Models

1. This technical proposal specifies the verifiable, fail-closed verification boundary linking **Requirement (`REQUIREMENT-ZERO` / `requirement-NNNN`) → Architectural Decision (`PREFLIGHT-ADR`) → Execution Bridge (`SPECS-TASKS-BRIDGE`) → Source Blobs → Automated Tests → Pull Request Admission → Merge Promotion**.
2. A **deterministic gate** under this proposal is a versioned verifier bound by `protocol/release-manifest.json`, `protocol/pwsh-ast.lock.json`, and `protocol/toolchain.lock.json` that, given identical Git tree blobs, identical locked tool digests, and an identical base-branch policy, produces the exact same exit code (`0` for `ALLOW`/`PASS`; `!= 0` for `DENY`/`BLOCKED` with explicit error codes) without consulting unpinned network state, host timezone/wall-clock, random seeds, or language models.
3. **Absolute Ban on Model Ratification:** outputs, reviews, risk scores, or `"LGTM"` strings produced by any language model or agent are strictly advisory and never satisfy human ratification, test execution attestation, or governance path authorization.

---

## Art. 2 — Explicit Trust Boundaries & Pre-Ratification Bootstrap (Zones 1, 2, and 3)

1. **Zone 1 (Workstation / Task Agent — Untrusted for Authorization):**
   - Agents and local contributors propose commits on isolated branches.
   - Boolean flags, coverage counts, or strings supplied by an agent (`verified: true`, `root_policy_key_signed: true`, `signer_role: "operator_sovereign"`, `--covered-lines`, `requires_ratification: false`) are **never** accepted as proof of identity, ratification, coverage, or CI execution. Raw offline policy evaluation requires `--policy-fixture-only` and always emits `admission_authorized: false`.
2. **Zone 2 (Isolated CI Executor — Authenticated Admission Chain vs Proposal Verification):**
   - `.github/workflows/smard-gate.yml` separates **Proposal Verification** (`proposal-verification`, which executes candidate TCB/hygiene/unit/OOD checks in a read-only candidate tree without granting production admission) from **Authenticated Production Admission** (`authenticated-admission-gate`).
   - `authenticated-admission-gate` loads verifiers, schemas, capabilities, and Rego policy **exclusively** from the protected base branch (`trusted-gate/`) and never falls back to candidate code. Before initial ratification on `main`, `authenticated-admission-gate` fails closed with `ADMISSION_BLOCKED_BOOTSTRAP_UNRATIFIED` rather than allowing candidate self-certification.
   - Once ratified on `main`, `protocol/smard_gatekeeper.py admit-pr --mode production` enforces the mandatory chain: independent `base/HEAD` channel → ratified `release-manifest.json` + OPA SHA-256 lock check → real candidate-blob collectors (`protocol/build_evidence_bundle.py`) + mandatory `surface_collectors` provenance → purpose-separated OpenSSH & Zone-2 DSSE v2 verification → sole OPA v1.23.0 decision.
3. **Zone 3 (Human Sovereign Authority — Reserved Exclusively to the Operator):**
   - Only Professor Sean Mardem may ratify `REQUIREMENT-ZERO.MD`, `requirement-NNNN.md`, `PREFLIGHT-ADR.md`, or `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`, pin his sovereign OpenSSH Ed25519 public keys in `protocol/trust/trust-policy.json`, or produce purpose-separated detached `SSHSIG` signatures (`smard-tcb-release-manifest-v1`, `smard-receipt-ratification-v1`, `smard-pr-ratification-v1`, `smard-root-policy-override-v1`).

---

## Art. 3 — Proposed Single Normative Policy Engine (OPA v1.23.0) & Self-Contained Wire Contract

*(Proposed for Operator decision; Cedar `smard_pr_gate.cedar` and `smard_pr_gate.cedarschema` are preserved as a non-blocking research comparator in `docs/explorations/cedar-comparator/`.)*

1. **Stage 1 — Strict Wire Loader (`smard_gatekeeper.py::strict_loads_json_bytes`):**
   - Rejects empty payloads, NUL bytes, UTF-16/UTF-32 BOMs, duplicate keys at any depth, `NaN`/`Infinity`, **all floating-point or exponent tokens** (`ERR_FLOAT_TOKEN_FORBIDDEN`), integers outside `[-9007199254740991, 9007199254740991]`, and unpaired UTF-16 surrogates (`U+D800..U+DFFF`).
2. **Stage 2 — Self-Contained Draft 2020-12 JSON Schema (`protocol/policy/smard_pr_bundle_2020_12.schema.json`):**
   - Resolves 100% locally via `#/$defs/...` with `"additionalProperties": false` on root and all nested objects, offline `referencing.Registry` blocking external URNs, all `24` mandatory root keys required (including `surface_collectors`), strict Python `int`/`bool` type checkers, and canonical `NFC` + `NFKC` validation on `changed_files`.
3. **Stage 3 — Sole Decision Authority (`OPA v1.23.0` + `smard_pr_gate.rego`):**
   - Evaluated via `opa eval --strict --strict-builtin-errors --fail --capabilities protocol/policy/capabilities.hermetic.json` (after verifying the OPA binary SHA-256 against `protocol/toolchain.lock.json`) using an explicit **33-builtin pure deterministic allowlist** (`"allow_net": []`, zero `time.*`, `rand.*`, `uuid.*`, `http.*`, `net.*`, or `opa.runtime` builtins).
   - **Exact Rational Integer Diff Coverage:** enforces exact integer cross-multiplication $c \times 10000 \ge m \times b$ whenever $m > 0$, binds $(c, m)$ strictly from verified Zone-2 DSSE v2 receipts cross-checked against `git diff -U0` Python AST executable lines, and blocks `0/0` coverage on non-trivial production Python changes unless signed with the Root Policy override key.
   - Denies immediately on any `scanner_errors`, any `surface_collectors` entry in `not_executed_or_failed` or inconsistent `not_applicable`, ratification downgrade on protected/normative paths, missing/unverified `test_attestation`, `analyzed_code_units < expected_code_targets`, or NTFS/Unicode path anomalies.

---

## Art. 4 — Closed-Set Trusted Computing Base Manifest & Detached Signature Verification

1. `protocol/release-manifest.json` commits exact byte counts, `SHA-256` digests, strictly validated encodings (`UTF-8` / `UTF-8-BOM`), and line endings (`LF`) of the complete closed-set TCB (`.gitattributes`, `.github/**`, `protocol/**` including `pwsh-ast.lock.json`, and `tests/**`), plus `toolchain_lock_sha256`.
2. `protocol/verify_attestation.py` verifies `MANDATORY_TCB_PATHS`, walks `protocol/`, `.github/`, `tests/`, `policy/`, and `policies/` without following symlinks (`os.walk(..., followlinks=False)`), rejects symlinks/NTFS junctions and non-empty `.gitkeep` files, flags any unmanifested file, enforces single-occurrence anchored receipt state markers outside HTML comments, and verifies purpose-separated detached OpenSSH Ed25519 `SSHSIG` signatures.
3. `protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` enforces strict `UTF8Encoding($false, $true)` decoding, balanced HTML comments without hidden state markers, exact single-occurrence state fields (`State: awaiting response` paired with `State of the response: not yet received`), and full parity with `protocol/release-manifest.json` and `protocol/toolchain.lock.json`.

---

## Art. 5 — Capability Classification: Connected Collectors vs Standalone Library Guards

1. **Connected Core & Conditional Surface Collectors (invoked automatically by `build_evidence_bundle.py` / `admit-pr`):**
   - **Candidate-Tree Blob & Worktree Hygiene (`protocol/smard_gatekeeper.py`):** scans candidate/staged/`HEAD` Git blobs and working-tree files, enforces 0-byte `.gitkeep`, blocks `120000` symlinks, `160000` gitlinks, NTFS junctions, and NTFS leaf-vs-leaf / leaf-vs-directory casefold collisions.
   - **PowerShell 7 AST & Lockfile Gate (`protocol/Invoke-SmardPwshAstGate.ps1` + `protocol/pwsh-ast.lock.json`):** `[CmdletBinding(PositionalBinding=$false)]`, `-TargetListJson`, `analyzedFiles`, full canonicalization over `TypeDefinitionAst`, `AttributeAst`, `SwitchStatementAst`, `ForEachStatementAst`, redirections, nested `clean {}` functions, and full `ScriptRequirements`/`ModuleSpecification`, with collision-proof `::fn::` / `::type::` / `::<script_top_level>` keys.
   - **GitHub Actions YAML 1.2 Core & Composite Action Guard (`protocol/guards/gha_workflow_guard.py`):** strict YAML 1.2 Core Schema (`012 -> 12`), workflow + composite/docker/node action schema validation, `pwsh ... {0}` shell templates, matrix expansion, fail-closed `:incomplete-analysis:` findings, transitive local `./` action auditing via candidate `blob_loader`, and quote-aware `${{ ... }}` PowerShell sink detection.
   - **Cross-Language Contract & Lockfile Scanner Guard (`protocol/guards/contract_guard.py`):** PEP 508 + `requirements.txt:<constraints>` `osv-scanner` staging with strict JSON validation, balanced-token semantic Rust/PyO3/NAPI-RS type & arity parity (failing closed on unmapped Rust types), staged `cargo check --offline` / `rustc`, and explicit `verification_level` reporting.
   - **Bidirectional 5-Surface Bridge (`smard_gatekeeper.py::verify_bridge_coverage`):** activated automatically when `docs/requirements/*.md` define `REQ-*` specs.
2. **Standalone / Opt-In Library Modules (versioned in TCB and verified by unit/OOD suites, not auto-invoked by `smard-gate.yml` PR admission unless wired by a host service):**
   - **Multi-Parent Git SSH Ed25519 Guard (`protocol/guards/git_attestation_guard.py`):** enforces `ssh-ed25519` exclusively in both `allowed_signers` and commit `SSHSIG` wire envelopes across all commit parents.
   - **Speculative Semantic Merge Queue (`protocol/guards/semantic_merge_queue.py`):** `$GIT_COMMON_DIR/info/attributes` under cross-process lock, standalone `weave` CLI 3-way shim + `GIT_TRACE2_EVENT` driver-invocation proof (`DRIVER_EXEC_ERROR` vs `ort` vs proven AST driver), and flow-sensitive Python AST arity/PEP 570 tracking.
   - **Context Provenance & SCIP Protobuf Selector (`protocol/guards/context_provenance.py`):** pure-Python `scip.proto` wire decoder (`decode_scip_documents`) with span-scoped occurrence edges, `("darwin", "linux", "win32")` platform union, AST `@no_type_check` detection, and atomic `<head_sha>` Git tree mode verification (`vcs_type` in `{"git", "git_dirty_snapshot", "nongit_snapshot"}`).
   - **MCP HTTP Gateway + Tenuo Warrants (`protocol/guards/mcp_tenuo_gateway.py`):** mandatory `mcp-session-id` enforcement, Warrant-before-DNS validation, hop-by-hop `SafeTransport` redirect authorization against `[*parent_chain, leaf_warrant]`, handle-bound Win32 (`CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT` + `nNumberOfLinks == 1`) & POSIX (`dir_fd` + `O_NOFOLLOW`) filesystem jail without 1-to-many Unicode folding, and bounded `drain_receipts()` + `acknowledge_receipts()` verification.

---

## Art. 6 — Pending Operator Decisions & Pre-Ratification Status

This proposal remains in `awaiting response`. Promotion to production requires the Operator's sovereign decisions on: (1) ratifying OPA v1.23.0 as sole normative engine vs future Cedar migration; (2) pinning the Operator's real OpenSSH Ed25519 public keys in `protocol/trust/trust-policy.json` and producing detached `protocol/release-manifest.json.sig` (`smard-tcb-release-manifest-v1`); and (3) configuring GitHub branch protection rulesets, hosted runner OIDC JWKS, and Zone-2 CI signing keys (wiring `--dsse-attestation` from a segregated Zone-2 test job into `authenticated-admission-gate`) on the remote repository.
