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
2. A **deterministic gate** under this proposal is a versioned verifier bound by `protocol/release-manifest.json` and `protocol/toolchain.lock.json` that, given identical Git tree blobs, identical locked tool versions, and an identical base-branch policy, produces the exact same exit code (`0` for `ALLOW`/`PASS`; `!= 0` for `DENY`/`BLOCKED` with explicit error codes) without consulting unpinned network state, host timezone/wall-clock, random seeds, or language models.
3. **Absolute Ban on Model Ratification:** outputs, reviews, risk scores, or `"LGTM"` strings produced by any language model or agent are strictly advisory and never satisfy human ratification, test execution attestation, or governance path authorization.

---

## Art. 2 — Explicit Trust Boundaries (Zones 1, 2, and 3)

1. **Zone 1 (Workstation / Task Agent — Untrusted for Authorization):**
   - Agents and local contributors propose commits on isolated branches.
   - Boolean flags or strings supplied by an agent in JSON (`verified: true`, `root_policy_key_signed: true`, `signer_role: "operator_sovereign"`) are **never** accepted directly as proof of identity, ratification, or CI execution.
2. **Zone 2 (Isolated CI Executor — Authenticated Bundle Producer):**
   - `.github/workflows/smard-gate.yml` checks out verifiers, schemas, capabilities, and Rego policy exclusively from the **protected base branch** (`trusted-gate/`), and inspects the candidate commit (`candidate-repo/`) strictly as untrusted data.
   - `protocol/build_evidence_bundle.py` derives `changed_files`, `candidate_tree_sha40`, `scanner_telemetry`, `scanner_errors`, `test_attestation`, `human_ratification`, and `root_policy_key_signed` solely from live Git objects (`git diff-tree -r -z`, `git ls-tree -r -z`), base-branch `trust-policy.json`, verified Zone-2 DSSE (`DSSEv1` `application/vnd.in-toto+json`) test receipts, and verified Zone-3 detached OpenSSH Ed25519 signatures.
3. **Zone 3 (Human Sovereign Authority — Reserved Exclusively to the Operator):**
   - Only Professor Sean Mardem may ratify `REQUIREMENT-ZERO.MD`, `requirement-NNNN.md`, `PREFLIGHT-ADR.md`, or `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`, pin his sovereign OpenSSH Ed25519 public key in `protocol/trust/trust-policy.json`, produce detached `SSHSIG` signatures (`protocol/release-manifest.json.sig`), or authorize modifications to protected governance paths (`protocol/**`, `.github/**`, `.gitattributes`, `.gitmodules`, `CODEOWNERS`, `RULES.md`, `METHODOLOGY.md`, `AGENTS.md`, `*.rego`, `*.cedar`, `*.cedarschema`, `capabilities.hermetic.json`).

---

## Art. 3 — Proposed Single Normative Policy Engine (OPA v1.23.0) & Self-Contained Wire Contract

*(Proposed for Operator decision; Cedar `smard_pr_gate.cedar` and `smard_pr_gate.cedarschema` are preserved as a non-blocking research comparator in `docs/explorations/cedar-comparator/`.)*

1. **Stage 1 — Strict Wire Loader (`smard_gatekeeper.py::strict_loads_json_bytes`):**
   - Rejects empty payloads, NUL bytes, UTF-16/UTF-32 BOMs, duplicate keys at any depth, `NaN`/`Infinity`, **all floating-point or exponent tokens** (`ERR_FLOAT_TOKEN_FORBIDDEN`), integers outside `[-9007199254740991, 9007199254740991]`, and unpaired UTF-16 surrogates (`U+D800..U+DFFF`).
2. **Stage 2 — Self-Contained Draft 2020-12 JSON Schema (`protocol/policy/smard_pr_bundle_2020_12.schema.json`):**
   - Resolves 100% locally via `#/$defs/...` with `"additionalProperties": false` on root and all nested objects, offline `referencing.Registry` blocking external URNs, all `23` mandatory root keys required, strict Python `int`/`bool` type checkers, and canonical `NFC` + `NFKC` validation on `changed_files`.
3. **Stage 3 — Sole Decision Authority (`OPA v1.23.0` + `smard_pr_gate.rego`):**
   - Evaluated via `opa eval --strict --strict-builtin-errors --fail --capabilities protocol/policy/capabilities.hermetic.json` using an explicit **34-builtin pure deterministic allowlist** (`"allow_net": []`, zero `time.*`, `rand.*`, `uuid.*`, `http.*`, `net.*`, or `opa.runtime` builtins).
   - **Exact Rational Integer Diff Coverage:** replaces floating-point percentages with integer counts `covered_executable_lines` ($c \in [0, 10^9]$), `executable_lines_modified` ($m \in [0, 10^9]$), and `min_diff_coverage_bps` ($b \in [0, 10000]$, default `10000` from protected base), enforcing exact integer cross-multiplication $c \times 10000 \ge m \times b$ whenever $m > 0$.
   - Denies immediately on any `scanner_errors`, missing/unverified `test_attestation`, `analyzed_code_units < expected_code_targets`, trailing/empty path segments, `U+061C`/BiDi/`\p{M}`/fullwidth/tag codepoints (`U+E0000..U+E01EF`), or NTFS case/shortname path collisions.

---

## Art. 4 — Complete Trusted Computing Base Manifest & Detached Signature Verification

1. `protocol/release-manifest.json` commits exact byte counts, `SHA-256` digests, encodings (`UTF-8` / `UTF-8-BOM`), and line endings (`LF`) of the complete TCB: `.gitattributes`, `.github/CODEOWNERS`, `.github/workflows/smard-gate.yml`, `protocol/**` (verifiers, assemblers, guards, Rego policy, closed JSON Schema, hermetic capabilities, trust policy, toolchain lock), and `tests/**` acceptance suites.
2. `protocol/verify_attestation.py` verifies all TCB file digests, flags any unmanifested file inside `protocol/` or `.github/workflows/`, and verifies detached OpenSSH Ed25519 `SSHSIG` signatures in pure `cryptography` (cross-checked with `ssh-keygen -Y verify` when installed).
3. `protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` verifies exact byte/EOL digests of Section 1 in `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md` alongside state-machine invariants (`State: awaiting response` paired with `State of the response: not yet received`).

---

## Art. 5 — Remediated Deterministic Guards & Conditional Surface Modules

1. **Candidate-Tree Blob & Worktree Hygiene (`protocol/smard_gatekeeper.py`):**
   - Fails closed on non-zero Git exit codes (`exit 128`), uses `-c core.quotePath=false` with NUL-delimited `-z`, decodes paths as strict UTF-8 (`ERR_NON_UTF8_FILENAME`), blocks Git `120000` symlinks, `160000` gitlinks, and Windows NTFS directory junctions (`os.path.isjunction`), scans both staged/candidate Git blobs and working-tree files, checks 4-byte UTF-32 BOMs prior to 2-byte UTF-16 BOMs, scans dotfiles (`.env`, `CODEOWNERS`) and `tests/` without self-containment exemptions, and reports exact `enumerated_files` vs `analyzed_files`.
2. **Bidirectional 5-Surface Bridge Coverage (`smard_gatekeeper.py::verify_bridge_coverage`):**
   - Rejects `.txt` files, detects NTFS casefold collisions, extracts `# r[impl ...]` and `# r[verify ...]` only from real comments (`tokenize` for Python), requires disjoint implementation and verification surfaces, and verifies `seen:` ancestor `SHA-256` digests.
3. **PowerShell 7 AST Gate (`protocol/Invoke-SmardPwshAstGate.ps1`):**
   - Preserves `#Requires`, attributes, `param`, and explicit block labels (`begin`, `process`, `end`, `clean` + `Unnamed` + `Traps`) in `__top_level__` `SHA-256`, namespaces lockfile keys as `<file>::<symbol>`, validates `.psd1` via `CheckRestrictedLanguage`, and fails closed on empty target sets or missing `PSScriptAnalyzer` (unless `-SkipPSScriptAnalyzer` is explicitly set).
4. **GitHub Actions Strict YAML Guard (`protocol/guards/gha_workflow_guard.py`):**
   - Parses workflows via duplicate-key-rejecting YAML-1.2 `_StrictGhaYamlLoader` (invariant to quoted `"jobs"`/`"build"` keys and `"on"` placement after `"jobs"`) and audits all PowerShell steps with `Invoke-SmardPwshAstGate.ps1`.
5. **Multi-Parent Git SSH Guard (`protocol/guards/git_attestation_guard.py`):**
   - Enforces non-disableable sovereign protection over `*.cedar`, `*.cedarschema`, `.gitattributes`, `.gitmodules`, `capabilities.hermetic.json`, `CODEOWNERS` (exact Linux casing), and `protocol/**`; unifies Greek `Σ/ς -> σ` and Turkish `İ -> i` NTFS folding; detects leaf-vs-directory case collisions; inspects raw symlink blobs; and verifies DSSE receipts cryptographically.
6. **Cross-Language Contract & Scanner Guard (`protocol/guards/contract_guard.py`):**
   - Runs `osv-scanner` with relative `-L <lockfile_name>` in staging `cwd` (avoiding Windows `C:` colon splitting), propagates all scanner/extractor errors fail-closed (`rc=2`) in both file and directory modes, and fails closed when `pyrightconfig.json`/`tsconfig.json` or typechecker binaries are missing on active FFI surfaces.
7. **Context Provenance & SCIP Selector (`protocol/guards/context_provenance.py`):**
   - Blocks dirty worktrees from claiming clean `HEAD` `SHA-40`, verifies all 7 `[EVIDENCE ...]` header attributes and recomputed HMAC directly against `rendered_text`, fails closed on missing `ty`/`pyrefly` or non-zero `pyrefly` partial SCIP output, handles `@no_type_check` with `SecurityEvent` + AST return-type fallback + line-preserving staging, and pins `--python-platform` deterministically.
8. **Speculative Semantic Merge Queue (`protocol/guards/semantic_merge_queue.py`):**
   - Unpacks static/local-const `*args` and `**kwargs` with parameter-kind orthogonality, builds the candidate commit once via `git commit-tree`, requires runtime test execution (rejecting `pytest` exit `5` when code exists), promotes via atomic Compare-And-Swap `git update-ref` verifying `HEAD^{tree} == merged_tree_sha`, requires an explicitly selected `--merge-driver {ort,weave,mergiraf}`, and neutralizes PR `.gitattributes` `merge=union`/`merge=ours` via `* merge=text` in `.git/info/attributes`.
9. **End-to-End MCP Gateway + Tenuo Warrants (`protocol/guards/mcp_tenuo_gateway.py`):**
   - Binds ES256 session JWT `cnf.tenuo_holder_pub_hex` to per-call `BoundWarrant` (`X-Tenuo-Warrant` + `X-Tenuo-PoP` or `params._meta`, `NonceStore` anti-replay, explicit parameter allowlists, `content=Wildcard()` on `write_file`), `NtfsRealpathJailV3` (`\\?\` stripping, junction/ADS/device/`$Mft` + post-`realpath` 8.3 shortname check), and hop-by-hop preflighted `ssrfguard.httpx.SafeTransport`.

---

## Art. 6 — Pending Operator Decisions & Pre-Ratification Status

This proposal remains in `awaiting response`. Promotion to production requires the Operator's sovereign decisions on: (1) ratifying OPA v1.23.0 as sole normative engine vs future Cedar migration; (2) pinning the Operator's real OpenSSH Ed25519 public key in `protocol/trust/trust-policy.json` and producing detached `protocol/release-manifest.json.sig`; and (3) configuring GitHub branch protection rulesets and Zone-2 CI OIDC/signing keys on the remote repository.
