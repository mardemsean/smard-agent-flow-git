<!-- doc-audience: human, preserve-voice -->
# EXP-0001 — Lulaby Benchmark Archive & Cedar Research Comparator

![EXP-0001 benchmark archive overview (light PNG)](../assets/pr7-exp-0001-benchmark-overview.png)

- **Status:** Exploratory research archive reference (non-normative; outside the production Trusted Computing Base).
- **Immutable Research Revision (`PR #6`):** `cba8a647d229d08ee4648e208cfc304e6e23f516` (branched from `a2f7595ae4e314c27903638939b290a6af8186c8` in `mardemsean/smard-agent-flow-git`).

## 1. Segregation of the 296 Benchmark Artifacts

The `296` empirical benchmark files previously staged under `benchmarks/lulaby-adr-tests/**` (`113` suite files `s01`–`s12`, `13` adversarial files `a01`–`a12`, `18` replacement shootout files `r01`–`r12`, `23` convergence files `c01`–`c12`, `16` campaign validators `verify_squad_a..p.py`, `64` narrative reports, `48` historical metric files, and `.gitignore`) remain permanently recoverable and bit-for-bit preserved at commit `cba8a647d229d08ee4648e208cfc304e6e23f516`.

They are intentionally excluded from the production remediation branch for three reasons:
1. **Trust-Boundary Separation:** Campaign harnesses (`verify_squad_*.py`, `--skip-pytest`, historical v2 hash tables, and synthetic DNS/transport fixtures) measure exploratory shootouts and must never act as production admission gates.
2. **Elimination of Hidden Tool Coupling:** Fifty-one benchmark modules reference local unversioned `.bench-tools` directories rather than a locked, minimal production TCB.
3. **Audit Clarity:** Production promotion requires a small, self-contained, cryptographically manifest-bound TCB (`protocol/**`, `.github/workflows/smard-gate.yml`, `.github/CODEOWNERS`, `.gitattributes`, and `tests/**`).

To inspect or replay any historical benchmark suite from the public repository without polluting production branches:

```powershell
git fetch origin cba8a647d229d08ee4648e208cfc304e6e23f516
git worktree add ../lulaby-research-readonly cba8a647d229d08ee4648e208cfc304e6e23f516
```

## 2. Cedar Policy Comparator (`docs/explorations/cedar-comparator/`)

In accordance with the single-decision-engine remediation architecture, **Open Policy Agent (`OPA v1.23.0`)** is proposed as the sole normative PR admission engine in `protocol/policy/smard_pr_gate.rego` (compiled under the **33-builtin** explicit allowlist `protocol/policy/capabilities.hermetic.json`).

The Cedar policy artifacts (`smard_pr_gate.cedar` and `smard_pr_gate.cedarschema`) are preserved under `docs/explorations/cedar-comparator/` strictly as a **non-blocking research comparator** pending any future sovereign decision by the Operator:
- `smard_pr_gate.cedar` (`SHA-256` at `cba8a647`: `bc8862ba7f55aea9d8912f8e60449728d2240a49119403220af7a77203ef719b`)
- `smard_pr_gate.cedarschema` (`SHA-256` at `cba8a647`: `f6b8d56d3b198dc86ca7a223dc4740730f9e1c263e7ec5ab1c050f09ec6ce612`)

Known limitations documented before any future migration to Cedar as primary authority:
- Cedar `Long` uses signed 64-bit bounds (`[-2^63, 2^63-1]`) rather than RFC 7493 `[-2^53+1, 2^53-1]`, requiring upstream wire-guard enforcement.
- Fixed-point 4-decimal `__cedar::decimal` (`0.0001`) must be replaced by exact rational integer cross-multiplication (`covered_executable_lines * 10000 >= executable_lines_modified * min_diff_coverage_bps`).

## 3. Truthful 4-Tier Classification of Protocol Capabilities

| Component / Capability | Exact Classification in This Remediation Branch | Execution & Verification Boundary |
| --- | --- | --- |
| Authenticated Admission Orchestrator (`smard_gatekeeper.py admit-pr`) + Wire Guard + Draft 2020-12 Schema + `OPA v1.23.0` (`smard_pr_gate.rego` + 33-builtin `capabilities.hermetic.json`) | **1. Connected Core TCB** | Enforced in `.github/workflows/smard-gate.yml` (`authenticated-admission-gate` fails closed with `ADMISSION_BLOCKED_BOOTSTRAP_UNRATIFIED` until `main` holds ratified TCB + keys; `verify-bundle` CLI requires `--policy-fixture-only`) |
| Authenticated PR Bundle Assembler (`protocol/build_evidence_bundle.py`) & `surface_collectors` Provenance Map | **1. Connected Core TCB** | Assembles bundles from verified Git blobs, purpose-separated SSHSIGs, Zone-2 DSSE v2 receipts, `git diff -U0` AST coverage cross-checks, and real surface collectors |
| Closed-Set TCB Manifest, Receipt, & Signature/DSSE v2 Verifiers (`protocol/verify_attestation.py`, `Sign-SmardDeterministicProtocol.ps1 -VerifyOnly`, `release-manifest.json`, `toolchain.lock.json`) | **1. Connected Core TCB** | Closed-set scan over `protocol/`, `.github/`, `tests/`, `policy/`, `policies/` (`os.walk(..., followlinks=False)`), strict UTF-8 validation, single-occurrence receipt state anchors |
| Candidate-Tree Blob & Worktree Hygiene Scanner (`smard_gatekeeper.py audit-worktree`) | **1. Connected Core TCB** | Scans candidate/staged/`HEAD` blobs and worktree files, enforces 0-byte `.gitkeep`, blocks `120000`/`160000`/NTFS junctions and NTFS leaf/dir casefold collisions |
| PowerShell 7 AST & Lockfile Gate (`protocol/Invoke-SmardPwshAstGate.ps1` + `protocol/pwsh-ast.lock.json`) | **2. Connected Conditional Surface Collector** | Invoked automatically by `build_evidence_bundle.py` when `.ps1`/`.psm1`/`.psd1` change AND by `smard-gate.yml` over `protocol/` |
| GitHub Actions YAML 1.2 Core & Composite Action Guard (`protocol/guards/gha_workflow_guard.py`) | **2. Connected Conditional Surface Collector** | Invoked automatically by `build_evidence_bundle.py` when `.github/workflows/**`, `.github/actions/**`, or `**/action.y*ml` change AND self-audited in `smard-gate.yml` |
| Cross-Language Contract, FFI, OpenAPI, & `osv-scanner` Guard (`protocol/guards/contract_guard.py`) | **2. Connected Conditional Surface Collector** | Invoked automatically by `build_evidence_bundle.py` when lockfiles/manifests, `.rs`/`.pyi`/`.d.ts`, `openapi*`, or `*.schema.json` change; reports explicit `verification_level` |
| Bidirectional 5-Surface Requirement Bridge (`smard_gatekeeper.py::verify_bridge_coverage`) | **2. Connected Conditional Surface Collector** | Invoked automatically by `build_evidence_bundle.py` whenever `docs/requirements/*.md` define `REQ-*` specifications |
| Multi-Parent Git SSH Ed25519 Guard (`protocol/guards/git_attestation_guard.py`) | **3. Standalone / Opt-In Library Module** | Versioned in TCB and verified by unit/OOD suites (`ssh-ed25519` wire + `allowed_signers` enforcement), not auto-executed in `smard-gate.yml` PR admission |
| Speculative Semantic Merge Queue (`protocol/guards/semantic_merge_queue.py`) | **3. Standalone / Opt-In Library Module** | Versioned in TCB and verified by unit/OOD suites (proven `weave`/`mergiraf` driver shim + `$GIT_COMMON_DIR/info/attributes` lock + flow-sensitive AST arity), not wired to GitHub's hosted Merge Queue |
| Context Provenance & SCIP Protobuf Selector (`protocol/guards/context_provenance.py`) | **3. Standalone / Opt-In Library Module** | Versioned in TCB and verified by unit/OOD suites (span-scoped `scip.proto` wire decoder + atomic `<head_sha>` + `vcs_type`), non-authorizing context selector |
| MCP HTTP Gateway + Tenuo `BoundWarrant` PoP + Handle-Bound Jail + Pinned SSRF (`protocol/guards/mcp_tenuo_gateway.py`) | **3. Standalone / Opt-In Runtime Module** | Versioned in TCB and verified against live `127.0.0.1:0` servers in unit/OOD suites (`mcp-session-id`, Warrant-before-DNS, handle-bound Win32/POSIX jail, `drain_receipts`) |
| Operator Sovereign Key Pinning (`trust-policy.json`) & Detached Signatures (`release-manifest.json.sig`) | **4. Reserved to Human Operator** | Receipt remains `awaiting response`; Operator pins sovereign OpenSSH Ed25519 keys and signs detached manifest if ratified |
| GitHub Remote Branch Protection Rulesets, Hosted Runner OIDC JWKS, & External `witness` Infrastructure | **4. External Repository Infrastructure** | Cannot be proven from Git blobs alone; requires Operator GitHub repository settings |
