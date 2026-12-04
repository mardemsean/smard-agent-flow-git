<!-- doc-audience: human, preserve-voice -->
# Controlled Remediation Traceability Dossier — `SMARD-DETERMINISTIC-PROTOCOL-v1.0`

- **Status:** Unratified technical remediation proposal prepared for independent acceptance audit (`State: awaiting response` / `State of the response: not yet received`).
- **Exclusive Sovereign Authority:** Professor Sean Mardem (`@mardemsean`).
- **Base Commit (`main`):** `a2f7595ae4e314c27903638939b290a6af8186c8`
- **Audited Research Revision (`PR #6`, preserved untouched):** `cba8a647d229d08ee4648e208cfc304e6e23f516`
- **Remediation Branch & Draft PR:** `remediate/smard-deterministic-protocol-v1` ([Draft PR #7](https://github.com/mardemsean/smard-agent-flow-git/pull/7))

---

## 1. Mechanically Verified Traceability Matrix (`cba8a647` Original Code → Remediated Proposal → Reproducible Evidence)

Every file path, line span, and schema identifier cited in the **"Audited `cba8a647` Location & Defect"** column has been mechanically verified against Git revision `cba8a647d229d08ee4648e208cfc304e6e23f516`.

| Finding | Audited `cba8a647` Location & Defect | Remediated Implementation in This Branch | Reproducible Verification Evidence |
| --- | --- | --- | --- |
| **F01 (P0)** Self-declaratory bundle accepted as authorization | `protocol/smard_gatekeeper.py:1786-1853, 1882-1913, 2133-2141` (`evaluate_pr_bundle` & `verify-bundle` trusting unauthenticated booleans `human_ratification.verified`, `root_policy_key_signed`, and unverified `candidate_tree_commit_sha40`); synthetic fixture in `tests/test_smard_deterministic_protocol.py:24-64`. | Added `protocol/build_evidence_bundle.py`, `protocol/verify_attestation.py`, `protocol/trust/trust-policy.json`, and `.github/workflows/smard-gate.yml`. Bundle fields are derived from live Git commits/trees (`git diff-tree -r -z`, `git rev-parse`), base-branch `release-manifest.json`, verified `DSSEv1` (`application/vnd.in-toto+json`) Ed25519 CI receipts, and verified OpenSSH `SSHSIG` Ed25519 detached signatures. | `tests/test_evidence_boundary.py::test_authenticated_bundle_assembler_and_git_cross_verification_closes_f01` + `zizmor` (`0` findings on `.github/workflows/smard-gate.yml`). |
| **F02 (P1)** Worktree hygiene scanner fail-open on Git/encoding/path errors | `protocol/smard_gatekeeper.py:2055-2108` (`:2057-2063` ignoring `git` exit `128` -> `PASS`; `:2073-2078` skipping quoted non-ASCII filenames like `café.ts` and reading symlinks without candidate-blob binding; `:2089-2092` skipping `UTF-16` via `UnicodeDecodeError`; `:2105` reporting enumerated count as `scanned_files`). | Rewrote `audit_worktree_hygiene` in `protocol/smard_gatekeeper.py`: checks all Git exit codes fail-closed, uses `-c core.quotePath=false` + `-z`, inspects both candidate Git blobs (`--commit <sha>`) and dirty working-tree files, checks 4-byte `UTF-32` BOMs prior to 2-byte `UTF-16` BOMs, blocks `120000` symlinks, `160000` gitlinks, and Windows NTFS junctions (`os.path.isjunction`), enforces self-containment across `tests/`, and reports separate `enumerated_files` vs `analyzed_files`. | `tests/test_smard_deterministic_protocol.py::test_audit_worktree_hygiene_closes_all_f02_fail_open_vectors` (`6` sub-vectors) + `audit-worktree --commit HEAD` (`verdict: "PASS"`). |
| **F03 (P1)** Unauthenticated receipt ceremony & incomplete TCB coverage | `protocol/Sign-SmardDeterministicProtocol.ps1:168-220, 227-260` (TTY redirect heuristic `[Console]::IsInputRedirected` at `:228` and phrase hash at `:251-260` without asymmetric key); `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md:20-26` (covering `7` files, omitting `.gitattributes:2-7` and `tests/test_smard_deterministic_protocol.py`). | Added `protocol/release-manifest.json` (`26` governed TCB & test files) and `protocol/toolchain.lock.json`; hardened `protocol/Sign-SmardDeterministicProtocol.ps1` (`UTF-8-BOM, LF`) to cross-verify all `27` Section 1 receipt rows against `release-manifest.json` and require `protocol/release-manifest.json.sig` for `State: ratified`. Receipt kept strictly in `State: awaiting response` / `not yet received`. | `pwsh -NoProfile -File protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` (`exit 0`) + `verify_attestation.py verify-manifest` (`ok: true`) + `--require-ratified` negative control (`exit 1`). |
| **F04 (P1)** Competing policy engines, broken URN `$ref`s, float rounding & integer bounds | `protocol/policy/smard_pr_bundle_2020_12.schema.json:3, 6-16, 24-56, 65-84` (`$id: "urn:smard:protocol:v1:pr-bundle"` with `8` unresolvable `urn:smard:protocol:v1:common-defs#/$defs/*` `$ref`s at `:27,33,39,43,46,49,52,55`, `secrets_leaked` lacking `maximum` at `:68-71`, and `11` violation arrays omitted from `required`); `protocol/smard_gatekeeper.py:1743-1770, 1950-1963` (IEEE-754 float rounding `99.999999999999999999999 -> 100.0`); `protocol/policy/smard_pr_gate.rego:235-280` (allowing `"docs/"`); `protocol/policy/smard_pr_gate.cedar:18-21, 136-137` and `benchmarks/lulaby-adr-tests/replacements/r01_policy_cedar_vs_opa/test_replacement.py:773-783, 1093-1095, 1120-1129`. | Proposed **OPA `v1.23.0`** (`protocol/policy/smard_pr_gate.rego`) as sole normative engine under a **34-builtin pure allowlist** (`protocol/policy/capabilities.hermetic.json`), archiving Cedar in `docs/explorations/cedar-comparator/`. Made `smard_pr_bundle_2020_12.schema.json` 100% self-contained (`#/$defs/...`, `additionalProperties: false`, `23` required keys, explicit `[-9007199254740991, 9007199254740991]` bounds on `safeInt`/`safeNonNegativeInt`), paired with `strict_loads_json_bytes` (forbidding all wire float tokens), `build_strict_schema_validator` (`type(v) is int`), and exact integer rational diff coverage `covered * 10000 >= modified * min_bps`. | `tests/test_policy_contract.py` (`11` cases incl. `test_integer_float_bool_and_safe_int_bounds_matrix`) + `tests/ood/run_ood_validation.py` (`OOD-08`, `OOD-09`). |
| **F05 / C05** PowerShell AST block-identity collision & lockfile overwrite | `benchmarks/lulaby-adr-tests/convergence/c05_pwsh7_ast_remediation_and_fresh_params/Invoke-SmardPwshAstGate.ps1:1758-1772, 1916-1924` (concatenating `BeginBlock`/`ProcessBlock`/`EndBlock`/`CleanBlock` without block labels into global `__top_level__`). | Promoted remediated `protocol/Invoke-SmardPwshAstGate.ps1` tagging `BeginBlock`, `ProcessBlock`, `EndBlock`, `CleanBlock`, and `DynamicParamBlock` distinctly, namespacing `<relFile>::<symbol>`, and failing closed on empty directories or missing `PSScriptAnalyzer`. | `tests/test_defective_guards_remediated.py::test_c05_pwsh_ast_block_identity_multifile_lockfile_and_fail_closed` + `OOD-01` (`clean{}` vs `end{}`). |
| **F05 / C06** Hand-rolled YAML pre-parser dropping quoted/reordered GHA steps | `benchmarks/lulaby-adr-tests/convergence/c06_gha_hardened_trinca_fresh_params/smard_gha_verifier.py:618-660` (`parse_gha_document` line/indentation scanner). | Implemented `protocol/guards/gha_workflow_guard.py` using duplicate-key-rejecting `PyYAML` `_StrictGhaYamlLoader` + `Invoke-SmardPwshAstGate.ps1` + optional `zizmor`. | `tests/test_defective_guards_remediated.py::test_c06_gha_strict_pyyaml_quoted_keys_reordered_on_and_duplicate_keys` + `OOD-02`. |
| **F05 / C07** Git SSH guard omitting `.cedar`/`.gitattributes` & 64-byte zero DSSE bypass | `benchmarks/lulaby-adr-tests/convergence/c07_git_allparent_attestation_fresh_params/smard_git_attestation_guard.py:76-92, 382-398, 905-912` (`SOVEREIGN_PROTECTED_PATTERNS` missing `*.cedar`/`*.cedarschema`/`.gitattributes`, and `:908` `sig_verified = len(sig_raw) == 64` fallback). | Implemented `protocol/guards/git_attestation_guard.py` protecting `*.cedar`, `*.cedarschema`, `.gitattributes`, `capabilities.hermetic.json`, `U+0130` Turkish/Greek NTFS casefolding, `120000`-vs-directory collisions, and all octopus parents; moved DSSE verification to pure `cryptography` Ed25519 in `verify_attestation.py`. | `tests/test_defective_guards_remediated.py::test_c07_git_attestation_guard_blocks_cedar_gitattributes_symlink_collision_and_zero_dsse` + `OOD-03` (3-parent octopus merge). |
| **F05 / C08** Semantic merge queue skipping `*args`/`**kwargs` & re-computing tree | `benchmarks/lulaby-adr-tests/convergence/c08_mergetree_semantic_queue_fresh_params/smard_semantic_merge_queue.py:823-835, 890-916` (`if not has_starred and not has_double_star:` bypassing unpacked arity checks). | Implemented `protocol/guards/semantic_merge_queue.py` unpacking static/const `*args`/`**kwargs`, neutralizing PR `merge=union` via `.git/info/attributes`, requiring explicit `--merge-driver {ort,weave,mergiraf}` and mandatory `pytest` (`rc=5` blocked on code PRs), and promoting via CAS `git commit-tree` + `git update-ref` (`HEAD^{tree} == merged_tree_sha`). | `tests/test_defective_guards_remediated.py::test_c08_semantic_merge_queue_starred_arity_tree_cas_and_merge_union_defense` + `OOD-06` (live `weave v0.7.1`). |
| **F05 / C09** Directory-mode `osv-scanner` error swallowed & FFI typecheck skipped | `benchmarks/lulaby-adr-tests/convergence/c09_crosslang_ffi_contracts_fresh_params/smard_contract_guard.py:236-277, 317-330, 2381-2390` (swallowing `osv-scanner` `rc=127` in directory mode and skipping Python/TS FFI consumer typecheck when `pyrightconfig.json` is absent). | Implemented `protocol/guards/contract_guard.py` invoking `osv-scanner` with relative `-L <name>` in staged `cwd` (fixing Windows `C:` colon split), propagating any `returncode not in (0, 1)` as `rc=2` in both file and directory modes, and failing closed (`rc=2`) on missing `pyrightconfig.json`/`[tool.pyright]`/`tsconfig.json` + `pyrefly --preset strict`. | `tests/test_defective_guards_remediated.py::test_c09_contract_guard_propagates_directory_scanner_errors_and_missing_configs` + `OOD-04` + `OOD-05`. |
| **F05 / C10 & R09** Dirty-worktree provenance attribution, header tamper & partial SCIP | `benchmarks/lulaby-adr-tests/convergence/c10_context_selector_envelope_fresh_params/smard_context_engine_v2.py:822-831, 1448-1465, 1523-1527` and `benchmarks/lulaby-adr-tests/replacements/r09_codegraph_scip_knot_vs_wingbox/smard_scip_ast_selector.py:651-675, 708-735`. | Implemented `protocol/guards/context_provenance.py`: rejects dirty worktrees (`ERR_DIRTY_WORKTREE_PROVENANCE`, handling clean Windows `core.autocrlf`), requires non-null `envelopes` with full 7-attribute header HMAC recomputation, detects `@no_type_check`, fails closed on missing `ty`/`pyrefly` or non-zero SCIP exit, and enforces `pyrefly check --preset strict --python-platform`. | `tests/test_defective_guards_remediated.py::test_c10_r09_context_provenance_dirty_worktree_header_tamper_and_scip_guards` + `OOD-07`. |
| **F05 / C11 & R11** Unconnected MCP gateway/warrants, NTFS LongPath/8.3 & SSRF | `benchmarks/lulaby-adr-tests/convergence/c11_sandbox_ssrf_ntfs_tenuo_fresh_params/smard_isolation_guards_v2.py:435-688, 751-1000, 1360-1420` and `benchmarks/lulaby-adr-tests/replacements/r11_sandbox_pathvalidate_ssrf_mcp/test_replacement.py:1649-1690`. | Implemented end-to-end `protocol/guards/mcp_tenuo_gateway.py`: live `127.0.0.1:0` HTTP MCP server binding ES256 JWT `cnf.tenuo_holder_pub_hex` to per-call `tenuo.BoundWarrant` (`X-Tenuo-*` & `params._meta.tenuo`, attenuated `ttl_seconds=120`, `NonceStore` replay block, `content=Wildcard()` on `write_file`), `NtfsRealpathJailV3` (`<=4096B` LongPath, `<=255B`/segment, junction/ADS/`{ABCDE~1` shortname block), and `PinnedSsrfClientV3` (`trust_env=False`, hop-by-hop pre-TCP redirect validation). | `tests/test_defective_guards_remediated.py::test_c11_live_e2e_mcp_gateway_jwt_tenuo_pop_ntfs_jail_and_pinned_ssrf` + `OOD-08` + `OOD-10`. |
| **F06 & F07** Reduced `verify_bridge_coverage` & non-independent `verify_squad_a..p` | `benchmarks/lulaby-adr-tests/replacements/r04_traceability_strictdoc_oft_mantra/test_replacement.py:381-513` vs `protocol/smard_gatekeeper.py:2012-2052`; `benchmarks/lulaby-adr-tests/shared/verify_squad_m.py:393-427, 1233`, `verify_squad_n.py:220-279, 955`, `verify_squad_o.py:301-390, 1114`. | Promoted full 5-surface `verify_bridge_coverage` into `protocol/smard_gatekeeper.py` (rejecting `.txt`, comments inside Python strings, NTFS case collisions, and missing impl/verify surfaces); excluded all `296` benchmark/validator files from the production branch (`EXP-0001`). | `tests/test_smard_deterministic_protocol.py::test_verify_bridge_coverage_requires_both_impl_and_verify_and_blocks_txt` + `EXP-0001-lulaby-benchmark-archive.md`. |

---

## 2. Numeric & Type Contract Clarification (`int` vs `float` vs `bool` vs `2^53 - 1`)

Standard JSON Schema Draft 2020-12 (`jsonschema.Draft202012Validator`) evaluates mathematical value equality on already-parsed Python numbers (`1.0 == 1` is `True`, so naked `Draft202012Validator` treats Python `float` `1.0` as `"integer"`, while rejecting `bool` `True`/`False`). Conversely, raw Python `isinstance(True, int)` is `True` and `True == 1` / `False == 0` is `True`.

To eliminate all cross-language ambiguity across Python, JSON Schema, and OPA:
1. **Stage 1 Wire Parser (`smard_gatekeeper.py::strict_loads_json_bytes`):** rejects every JSON token containing `.` or `e`/`E` (`parse_float` raises `ERR_FLOAT_TOKEN_FORBIDDEN`) and enforces `-9007199254740991 <= val <= 9007199254740991` (`-(2^53 - 1) .. +(2^53 - 1)`).
2. **Stage 2 Schema (`smard_pr_bundle_2020_12.schema.json` + `build_strict_schema_validator`):**
   - Every integer `$defs` entry (`safeInt`, `safeNonNegativeInt`, `lineCountInt`, `basisPointsInt`) declares explicit `"minimum"` and `"maximum"` bounds (`<= 9007199254740991`), so even naked `Draft202012Validator(schema)` rejects `9007199254740992`, `9007199254740993`, `9223372036854775808`, `-9223372036854775809`, `True`, and `False`.
   - `build_strict_schema_validator` extends `Draft202012Validator` with `type(instance) is int` and `type(instance) is bool`, rejecting in-memory floats (`0.0`, `1.0`, `100000.0`) as well.
3. **Stage 3 Policy (`smard_pr_gate.rego`):** enforces `is_strict_int_field` (`[-9007199254740991, 9007199254740991]`) and integer cross-multiplication for diff coverage (`covered_executable_lines * 10000 >= executable_lines_modified * min_diff_coverage_bps`).

---

## 3. Reproducible OOD Runner & Raw Evidence Files Published in This Branch

- **Portable OOD Suite Runner (in TCB manifest):** `tests/ood/run_ood_validation.py`
  - Full polyglot mode (all 10 probes including `osv-scanner`, `oasdiff`, `weave`, `pyrefly`, `ty`): `python -B tests/ood/run_ood_validation.py --output-json docs/explorations/remediation-evidence/raw-ood-results-win11.json`
  - Minimal CI core mode (`opa`, `pwsh`, `git`, `ssh-keygen`, `tenuo`, `ssrfguard`): `python -B tests/ood/run_ood_validation.py --core-only`
- **Raw Windows 11 OOD Output:** `docs/explorations/remediation-evidence/raw-ood-results-win11.json`
- **Raw Windows 11 Regression & Gate Outputs:** `docs/explorations/remediation-evidence/raw-regression-and-gates-win11.json`

---

## 4. Independent Acceptance Audit Runbook (Separate Clean Session)

```powershell
# 1. Clone published remediation branch directly from GitHub
git clone --branch remediate/smard-deterministic-protocol-v1 https://github.com/mardemsean/smard-agent-flow-git.git smard-audit-clean
Set-Location .\smard-audit-clean
git merge-base main HEAD  # Expected: a2f7595ae4e314c27903638939b290a6af8186c8

# 2. Pre-inspect subprocess calls (confirm Sign-SmardDeterministicProtocol.ps1 is NEVER called without -VerifyOnly)
Select-String -Path "tests\*.py","tests\ood\*.py" -Pattern "Sign-SmardDeterministicProtocol"

# 3. Verify OPA strict compilation under 34-builtin pure allowlist
opa check --strict --capabilities protocol/policy/capabilities.hermetic.json protocol/policy/smard_pr_gate.rego

# 4. Verify TCB release manifest (proposal mode = exit 0; --require-ratified = exit 1 negative control)
python -B protocol/verify_attestation.py verify-manifest --root .
python -B protocol/verify_attestation.py verify-manifest --root . --require-ratified  # Must exit 1

# 5. Verify documentary receipt invariants (-VerifyOnly ONLY; must remain 'awaiting response')
pwsh -NoProfile -File protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly

# 6. Audit committed candidate Git tree blobs & bibliography
$head = (git rev-parse HEAD).Trim()
python -B protocol/smard_gatekeeper.py audit-worktree --root . --commit $head
npm test

# 7. Execute regression suites (-W error) and OOD validation runner
python -B -m pytest -v -W error -p no:cacheprovider `
  tests/test_smard_deterministic_protocol.py `
  tests/test_evidence_boundary.py `
  tests/test_policy_contract.py `
  tests/test_defective_guards_remediated.py
python -B tests/ood/run_ood_validation.py --core-only
```
