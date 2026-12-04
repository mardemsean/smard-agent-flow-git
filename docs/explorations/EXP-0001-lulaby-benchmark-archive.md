<!-- doc-audience: human, preserve-voice -->
# EXP-0001 — Lulaby Benchmark Archive & Cedar Research Comparator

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

In accordance with the single-decision-engine remediation architecture, **Open Policy Agent (`OPA v1.23.0`)** is proposed as the sole normative PR admission engine in `protocol/policy/smard_pr_gate.rego` (compiled under the 34-builtin explicit allowlist `protocol/policy/capabilities.hermetic.json`).

The Cedar policy artifacts (`smard_pr_gate.cedar` and `smard_pr_gate.cedarschema`) are preserved under `docs/explorations/cedar-comparator/` strictly as a **non-blocking research comparator** pending any future sovereign decision by the Operator:
- `smard_pr_gate.cedar` (`SHA-256` at `cba8a647`: `bc8862ba7f55aea9d8912f8e60449728d2240a49119403220af7a77203ef719b`)
- `smard_pr_gate.cedarschema` (`SHA-256` at `cba8a647`: `f6b8d56d3b198dc86ca7a223dc4740730f9e1c263e7ec5ab1c050f09ec6ce612`)

Known limitations documented before any future migration to Cedar as primary authority:
- Cedar `Long` uses signed 64-bit bounds (`[-2^63, 2^63-1]`) rather than RFC 7493 `[-2^53+1, 2^53-1]`, requiring upstream wire-guard enforcement.
- Fixed-point 4-decimal `__cedar::decimal` (`0.0001`) must be replaced by exact rational integer cross-multiplication (`covered_executable_lines * 10000 >= executable_lines_modified * min_diff_coverage_bps`).

## 3. Classification of Protocol Capabilities (Integrated vs Conditional vs External Deployment)

| Component / Capability | Classification in This Remediation Branch | Execution & Verification Boundary |
| --- | --- | --- |
| Wire JSON parser + Self-contained Draft 2020-12 Schema + `OPA v1.23.0` (`smard_pr_gate.rego` + `capabilities.hermetic.json`) | **Integrated Core TCB** | Executed directly in `protocol/smard_gatekeeper.py verify-bundle` |
| Authenticated PR Bundle Assembler (`protocol/build_evidence_bundle.py`) | **Integrated Core TCB** | Derives bundle fields from Git objects, base-branch policy, verified signatures, and scanner exit codes |
| TCB Manifest & Detached Signature / DSSE Verifier (`protocol/verify_attestation.py` + `release-manifest.json` + `toolchain.lock.json`) | **Integrated Core TCB** | Pure `cryptography` Ed25519 `SSHSIG` & DSSE PAE verification + `ssh-keygen -Y verify` cross-check |
| Candidate-Tree Blob & Worktree Hygiene Scanner + 5-Surface Bridge Verifier (`protocol/smard_gatekeeper.py`) | **Integrated Core TCB** | `git ls-tree -r -z` / `git ls-files -z --stage`, UTF-16/32 BOM detection, NTFS junction/symlink block |
| PowerShell 7 AST & Block-Identity Gate (`protocol/Invoke-SmardPwshAstGate.ps1`) | **Integrated Surface Guard** (activated when `.ps1`/`.psm1`/`.psd1` present) | Official PowerShell 7 parser; preserves `begin`/`process`/`end`/`clean` identity and fails closed |
| GitHub Actions Strict YAML & Workflow Guard (`protocol/guards/gha_workflow_guard.py`) | **Integrated Surface Guard** (activated when `.github/workflows/*.yml` present) | Duplicate-key-rejecting YAML 1.2 `PyYAML` loader + `zizmor` + `Invoke-SmardPwshAstGate.ps1` |
| Multi-Parent Git SSH Attestation Guard (`protocol/guards/git_attestation_guard.py`) | **Integrated Core Guard** | Inspects all commit parents, NTFS case/dir collisions, `.cedar`/`.rego`/`.gitattributes`, `120000`/`160000` |
| Cross-Language Contract & Lockfile Scanner Guard (`protocol/guards/contract_guard.py`) | **Conditional Surface Guard** (activated when lockfiles, OpenAPI, `.proto`, PyO3, or NAPI-RS present) | Propagates `osv-scanner` / typechecker (`pyright`/`pyrefly`/`tsc`/`rustc`) errors fail-closed |
| Context Provenance & SCIP/AST Selector (`protocol/guards/context_provenance.py`) | **Integrated Support Guard** (non-authorizing context hygiene) | Clean-worktree blob provenance + full header HMAC verification + fail-closed `ty`/`pyrefly` SCIP |
| Speculative Semantic Merge Queue (`protocol/guards/semantic_merge_queue.py`) | **Integrated Queue Module** | Explicit `--merge-driver {ort,weave,mergiraf}`, unpacked `*args`/`**kwargs` AST check, CAS `update-ref` |
| MCP HTTP Gateway + Tenuo `BoundWarrant` PoP + NTFS Jail + Pinned SSRF (`protocol/guards/mcp_tenuo_gateway.py`) | **Integrated Runtime Isolation Module** | Live `127.0.0.1:0` ES256 JWT + `X-Tenuo-Warrant`/`X-Tenuo-PoP` (`NonceStore`) + `ssrfguard` socket pinning |
| Operator Sovereign Key Pinning (`protocol/trust/operator.pub`) & Detached Receipt Signature (`release-manifest.json.sig`) | **Reserved to Human Operator** (unimplemented by agent by mandate) | Receipt remains `awaiting response`; Operator pins public key and signs detached manifest if ratified |
| GitHub Remote Branch Protection, Hosted Runner OIDC / `witness` Deployment | **External Repository Infrastructure** (not verifiable from Git tree alone) | `.github/workflows/smard-gate.yml` versioned; remote branch ruleset requires Operator GitHub settings |
