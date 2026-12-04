#!/usr/bin/env python3
r"""
Portable Out-of-Distribution (OOD) Validation Suite for SMARD-DETERMINISTIC-PROTOCOL-v1.0
(tests/ood/run_ood_validation.py).

Design & Self-Containment Invariants:
- 100% repository-relative path resolution (`Path(__file__).resolve().parents[2]`), zero host paths.
- Distinct from unit regression suites (`tests/test_*.py`), testing novel OOD inputs across:
  OOD-01: PowerShell 7 `clean {}` vs `end {}` AST block identity (`pwsh`)
  OOD-02: GitHub Actions YAML folded-scalar `>-` expression injection & tag ref (`PyYAML` + AST)
  OOD-03: 3-parent Git octopus merge hiding `.cedarschema` & Turkish `U+0130` (`git` + `ssh-keygen`)
  OOD-04: Live `osv-scanner` on Windows `C:` / POSIX path (vulnerable `lodash@4.17.15` + corrupt `Cargo.lock`)
  OOD-05: Live `oasdiff` breaking OpenAPI diff + `pyrefly --preset strict` FFI consumer mismatch & positive control
  OOD-06: Live `weave` entity-level merge driver (or `ort` in `--core-only`) + `**kwargs` keyword-rename skew
  OOD-07: Live `ty` + `pyrefly --preset strict` catching `sys.platform == 'linux'` branch type bug
  OOD-08: Deep `>265`-char (`343`-byte) LongPath ALLOW + reparse/junction escape DENY + Greek final sigma `aς`/`AΣ`
  OOD-09: OPA v1.23.0 rational `9999 bps` coverage boundary with/without `root_policy_key_signed`
  OOD-10: Live HTTP MCP Gateway `params._meta.tenuo` bridge + `>1 MiB` DoS block + `ping` extra-arg block
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import ipaddress
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

import httpx
import tenuo
from cryptography.hazmat.primitives.asymmetric import ec

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PROTOCOL_DIR = REPO_ROOT / "protocol"
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402
from guards import (  # noqa: E402
    context_provenance as cp_guard,
    contract_guard as ct_guard,
    gha_workflow_guard as gha_guard,
    git_attestation_guard as git_guard,
    mcp_tenuo_gateway as mcp_gw,
    semantic_merge_queue as smq,
)


def _sha256_file(path: pathlib.Path | None) -> str | None:
    if path is None or not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _resolve_tool(explicit: pathlib.Path | None, env_var: str, names: tuple[str, ...]) -> pathlib.Path | None:
    if explicit is not None:
        return explicit if explicit.is_file() else None
    env_val = os.environ.get(env_var)
    if env_val:
        p = pathlib.Path(env_val)
        if p.is_file():
            return p
    venv_bin = pathlib.Path(sys.executable).resolve().parent
    for n in names:
        cand = venv_bin / n
        if cand.is_file():
            return cand
        found = shutil.which(n)
        if found:
            return pathlib.Path(found)
    return None


def _tool_version_line(exe: pathlib.Path | None, args: list[str]) -> str | None:
    if exe is None or not exe.is_file():
        return None
    proc = subprocess.run([str(exe), *args], capture_output=True, text=True, errors="replace", check=False)
    out = (proc.stdout + "\n" + proc.stderr).strip().splitlines()
    return out[0][:160] if out else f"exit={proc.returncode}"


def _base_valid_bundle() -> dict[str, Any]:
    return {
        "bundle_provenance": {
            "repository": "mardemsean/smard-agent-flow-git",
            "base_commit_sha40": "a" * 40,
            "candidate_commit_sha40": "b" * 40,
            "candidate_tree_sha40": "c" * 40,
            "policy_manifest_sha256": "d" * 64,
            "trusted_verifier_origin": "protected_base_branch",
            "builder_identity": "smard_trusted_ci_collector_v2",
        },
        "surface_collectors": {
            "python_ast_and_layers": {"status": "executed_clean", "reason": "python_ast_and_layer_scan_passed"},
            "untrusted_sinks": {"status": "executed_clean", "reason": "python_untrusted_sink_scan_passed"},
            "powershell_ast_and_lock": {"status": "not_applicable", "reason": "surface_not_present_or_modified"},
            "gha_workflows_and_actions": {"status": "not_applicable", "reason": "surface_not_present_or_modified"},
            "dependency_lockfiles_osv": {"status": "not_applicable", "reason": "surface_not_present_or_modified"},
            "contracts_openapi_ffi_schemas": {"status": "not_applicable", "reason": "surface_not_present_or_modified"},
            "doc_derivation_bridge": {"status": "not_applicable", "reason": "surface_not_present_or_modified"},
            "codeowners_governance": {"status": "executed_clean", "reason": "codeowners_ownership_verified"},
            "worktree_self_containment": {"status": "executed_clean", "reason": "candidate_tree_self_contained"},
            "trojan_unicode": {"status": "executed_clean", "reason": "candidate_tree_unicode_clean"},
            "secrets_hygiene": {"status": "executed_clean", "reason": "candidate_tree_secrets_clean"},
        },
        "requires_ratification": False,
        "human_ratification": {
            "verified": False,
            "signer_role": "none",
            "signature_fingerprint_sha256": "0" * 64,
            "signed_manifest_sha256": "0" * 64,
        },
        "llm_review": {"verdict": "none", "treated_as_approval": False},
        "changed_files": ["src/engine.py", "tests/test_engine.py"],
        "scanner_telemetry": {
            "enumerated_files": 10,
            "analyzed_files": 10,
            "expected_code_targets": 2,
            "analyzed_code_units": 2,
            "all_changed_code_files_trivial_init": False,
        },
        "scanner_errors": [],
        "root_policy_key_signed": False,
        "candidate_tree_commit_sha40": "b" * 40,
        "test_attestation": {
            "verified": True,
            "signer_zone": "ephemeral_ci_oidc",
            "git_commit_sha40": "b" * 40,
            "tree_sha40": "c" * 40,
            "exit_code": 0,
            "envelope_sha256": "e" * 64,
        },
        "diff_coverage": {"covered_executable_lines": 50, "executable_lines_modified": 50},
        "policy_thresholds": {"min_diff_coverage_bps": 10000},
        "layer_violations": [],
        "dynamic_import_violations": [],
        "ast_anchor_drifts": [],
        "doc_derivation_drifts": [],
        "workflow_security_findings": [],
        "new_lockfile_vulnerabilities": [],
        "unowned_files": [],
        "self_containment_violations": [],
        "trojan_unicode_findings": [],
        "config_spec_mismatches": [],
        "untrusted_sink_violations": [],
        "secrets_leaked": 0,
    }


def run_ood_suite(
    *,
    opa_bin: pathlib.Path | None = None,
    osv_bin: pathlib.Path | None = None,
    oasdiff_bin: pathlib.Path | None = None,
    weave_bin: pathlib.Path | None = None,
    pyrefly_bin: pathlib.Path | None = None,
    ty_bin: pathlib.Path | None = None,
    core_only: bool = False,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    resolved_opa = _resolve_tool(opa_bin, "SMARD_OPA_BIN", ("opa", "opa.exe"))
    resolved_pwsh = _resolve_tool(None, "SMARD_PWSH_BIN", ("pwsh", "pwsh.exe"))
    resolved_ssh = _resolve_tool(None, "SMARD_SSH_KEYGEN_BIN", ("ssh-keygen", "ssh-keygen.exe"))
    resolved_git = _resolve_tool(None, "SMARD_GIT_BIN", ("git", "git.exe"))
    resolved_osv = _resolve_tool(osv_bin, "SMARD_OSV_BIN", ("osv-scanner", "osv-scanner.exe"))
    resolved_oasdiff = _resolve_tool(oasdiff_bin, "SMARD_OASDIFF_BIN", ("oasdiff", "oasdiff.exe"))
    resolved_weave = _resolve_tool(weave_bin, "SMARD_WEAVE_BIN", ("weave-driver", "weave", "weave.exe"))
    resolved_pyrefly = _resolve_tool(pyrefly_bin, "SMARD_PYREFLY_BIN", ("pyrefly", "pyrefly.exe"))
    resolved_ty = _resolve_tool(ty_bin, "SMARD_TY_BIN", ("ty", "ty.exe"))

    if resolved_opa is None or resolved_pwsh is None or resolved_ssh is None or resolved_git is None:
        raise RuntimeError("Missing core TCB binary (opa, pwsh, ssh-keygen, or git)")

    if not core_only:
        missing_ext = [
            name
            for name, path_obj in (
                ("osv-scanner", resolved_osv),
                ("oasdiff", resolved_oasdiff),
                ("weave", resolved_weave),
                ("pyrefly", resolved_pyrefly),
                ("ty", resolved_ty),
            )
            if path_obj is None
        ]
        if missing_ext:
            raise RuntimeError(
                f"Full OOD mode requires conditional surface binaries (missing: {missing_ext}); "
                "pass explicit --*-bin paths or --core-only in minimal CI."
            )

    results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="smard_ood_") as td_raw:
        td = pathlib.Path(td_raw)

        # OOD-01: PowerShell 7.3+ `clean {}` vs `end {}` block identity
        d_ps = td / "ood01_ps"
        d_ps.mkdir()
        (d_ps / "clean_blk.ps1").write_text(
            "process { $x = 1 }\nclean { Remove-Variable x -ErrorAction SilentlyContinue }\n", encoding="utf-8"
        )
        (d_ps / "end_blk.ps1").write_text(
            "process { $x = 1 }\nend { Remove-Variable x -ErrorAction SilentlyContinue }\n", encoding="utf-8"
        )
        (d_ps / "clean_comment.ps1").write_text(
            "# header comment\r\nprocess { $x = 1 }\r\nclean {\r\n  # inner comment\r\n  Remove-Variable x -ErrorAction SilentlyContinue\r\n}\r\n",
            encoding="utf-8",
        )
        p_ps = subprocess.run(
            [
                str(resolved_pwsh),
                "-NoProfile",
                "-File",
                str(PROTOCOL_DIR / "Invoke-SmardPwshAstGate.ps1"),
                "-SkipPSScriptAnalyzer",
                "-TargetPaths",
                str(d_ps),
                "-BaseDir",
                str(d_ps),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        syms = json.loads(p_ps.stdout)["symbols"]
        h_clean = syms["clean_blk.ps1::<script_top_level>"]["sha256"]
        h_end = syms["end_blk.ps1::<script_top_level>"]["sha256"]
        h_clean2 = syms["clean_comment.ps1::<script_top_level>"]["sha256"]
        assert h_clean != h_end and h_clean == h_clean2
        results.append(
            {
                "id": "OOD-01",
                "surface": "PowerShell 7 AST clean{} vs end{} block identity",
                "passed": True,
                "clean_sha12": h_clean[:12],
                "end_sha12": h_end[:12],
                "comment_crlf_invariant": h_clean == h_clean2,
            }
        )

        # OOD-02: GHA YAML folded block scalar `>-` expression injection + unpinned tag action
        wf_ood = (
            "name: comment-bot\n"
            "on:\n"
            "  issue_comment:\n"
            "    types: [created]\n"
            "permissions:\n"
            "  contents: write\n"
            "jobs:\n"
            "  reply:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - run: >-\n"
            "          echo ${{ github.event.comment.body }}\n"
        ).encode("utf-8")
        f_wf = gha_guard.audit_workflow_yaml_bytes(
            wf_ood, source_name=".github/workflows/comment.yml", trusted_root=REPO_ROOT
        )
        assert any("unpinned-action-uses" in x for x in f_wf)
        assert any("template-injection-untrusted-expr" in x for x in f_wf)
        results.append(
            {
                "id": "OOD-02",
                "surface": "GHA YAML folded-scalar expression injection & tag ref",
                "passed": True,
                "findings": f_wf,
            }
        )

        # OOD-03: Signed 3-parent Git octopus commit hiding `.cedarschema` and Turkish `U+0130` (`POLİCY/`)
        g_repo = td / "ood03_octopus"
        g_repo.mkdir()
        sov_k = td / "sov_k"
        dev_k = td / "dev_k"
        for k in (sov_k, dev_k):
            subprocess.run([str(resolved_ssh), "-t", "ed25519", "-N", "", "-f", str(k), "-q"], check=True)
        allowed_sig = (
            f"maintainer {(td / 'sov_k.pub').read_text(encoding='utf-8').strip()}\n"
            f"agent-dev {(td / 'dev_k.pub').read_text(encoding='utf-8').strip()}\n"
        )
        subprocess.run(["git", "-C", str(g_repo), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(g_repo), "config", "core.autocrlf", "false"], check=True)
        subprocess.run(["git", "-C", str(g_repo), "config", "user.name", "Tester"], check=True)
        subprocess.run(["git", "-C", str(g_repo), "config", "user.email", "t@example.org"], check=True)
        subprocess.run(["git", "-C", str(g_repo), "config", "gpg.format", "ssh"], check=True)
        subprocess.run(["git", "-C", str(g_repo), "config", "commit.gpgsign", "true"], check=True)
        subprocess.run(["git", "-C", str(g_repo), "config", "user.signingkey", str(sov_k)], check=True)
        (g_repo / "a.py").write_bytes(b"A = 1\n")
        subprocess.run(["git", "-C", str(g_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(g_repo), "commit", "-m", "base"], check=True, capture_output=True)
        base_sha = subprocess.run(
            ["git", "-C", str(g_repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        ).stdout.strip()

        subprocess.run(["git", "-C", str(g_repo), "checkout", "-b", "b1", base_sha], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(g_repo), "config", "user.signingkey", str(dev_k)], check=True)
        (g_repo / "b1.py").write_bytes(b"B1 = 1\n")
        subprocess.run(["git", "-C", str(g_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(g_repo), "commit", "-m", "b1"], check=True, capture_output=True)

        subprocess.run(["git", "-C", str(g_repo), "checkout", "-b", "b2", base_sha], check=True, capture_output=True)
        (g_repo / "POL\u0130CY").mkdir()
        (g_repo / "POL\u0130CY/shadow.cedarschema").write_bytes(b"entity U;\n")
        subprocess.run(["git", "-C", str(g_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(g_repo), "commit", "-m", "b2"], check=True, capture_output=True)

        subprocess.run(["git", "-C", str(g_repo), "checkout", "main"], check=True, capture_output=True)
        (g_repo / "m.py").write_bytes(b"M = 1\n")
        subprocess.run(["git", "-C", str(g_repo), "config", "user.signingkey", str(sov_k)], check=True)
        subprocess.run(["git", "-C", str(g_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(g_repo), "commit", "-m", "m1"], check=True, capture_output=True)

        main_c = subprocess.run(["git", "-C", str(g_repo), "rev-parse", "main"], check=True, capture_output=True, text=True).stdout.strip()
        b1_c = subprocess.run(["git", "-C", str(g_repo), "rev-parse", "b1"], check=True, capture_output=True, text=True).stdout.strip()
        b2_c = subprocess.run(["git", "-C", str(g_repo), "rev-parse", "b2"], check=True, capture_output=True, text=True).stdout.strip()
        subprocess.run(["git", "-C", str(g_repo), "read-tree", "main", "b1", "b2"], check=True, capture_output=True)
        oct_tree = subprocess.run(["git", "-C", str(g_repo), "write-tree"], check=True, capture_output=True, text=True).stdout.strip()
        oct_commit = subprocess.run(
            ["git", "-C", str(g_repo), "commit-tree", oct_tree, "-p", main_c, "-p", b1_c, "-p", b2_c, "-S", "-m", "octopus"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        subprocess.run(["git", "-C", str(g_repo), "update-ref", "refs/heads/main", oct_commit], check=True)
        oct_res = git_guard.audit_commit_range(
            repo=g_repo, base_ref=base_sha, head_ref="main", allowed_signers_content=allowed_sig
        )
        assert oct_res.allowed is False and oct_res.exit_code == 1
        assert any("shadow.cedarschema" in v for v in oct_res.violations)
        results.append(
            {
                "id": "OOD-03",
                "surface": "3-parent Git octopus merge + Turkish U+0130 + .cedarschema",
                "passed": True,
                "violations_count": len(oct_res.violations),
            }
        )

        # OOD-04: Live `osv-scanner` on vulnerable `lodash@4.17.15` + corrupt `Cargo.lock`
        if not core_only and resolved_osv is not None:
            osv_dir = td / "ood04_osv"
            osv_dir.mkdir()
            (osv_dir / "package-lock.json").write_text(
                json.dumps(
                    {
                        "name": "ood-vuln-test",
                        "version": "1.0.0",
                        "lockfileVersion": 3,
                        "requires": True,
                        "packages": {
                            "": {"name": "ood-vuln-test", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
                            "node_modules/lodash": {"version": "4.17.15"},
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            res_osv_vuln = ct_guard.verify_lockfile_or_manifest(osv_dir, osv_bin=resolved_osv, offline_or_no_resolve=False)
            assert (
                res_osv_vuln["returncode"] == 1
                and len(res_osv_vuln["cves_detected"]) >= 1
                and res_osv_vuln["scanner_errors"] == []
            )

            corrupt_dir = td / "ood04_corrupt"
            corrupt_dir.mkdir()
            (corrupt_dir / "Cargo.lock").write_text("[[package]\nname = broken_toml", encoding="utf-8")
            res_osv_corrupt = ct_guard.verify_lockfile_or_manifest(corrupt_dir, osv_bin=resolved_osv)
            assert res_osv_corrupt["returncode"] == 2 and len(res_osv_corrupt["parse_errors"]) >= 1
            results.append(
                {
                    "id": "OOD-04",
                    "surface": "Live osv-scanner lockfile CVE detection & corrupt TOML fail-closed",
                    "passed": True,
                    "cves_detected_count": len(res_osv_vuln["cves_detected"]),
                }
            )

        # OOD-05: Live `oasdiff` breaking OpenAPI v3 diff + live `pyrefly --preset strict` FFI consumer check
        if not core_only and resolved_oasdiff is not None and resolved_pyrefly is not None:
            spec_v1 = td / "openapi_v1.yaml"
            spec_v2_break = td / "openapi_v2_break.yaml"
            spec_v2_ok = td / "openapi_v2_ok.yaml"
            spec_v1.write_text(
                "openapi: 3.0.3\ninfo:\n  title: T\n  version: '1.0'\npaths:\n  /items:\n    get:\n      responses:\n        '200':\n          description: ok\n",
                encoding="utf-8",
            )
            spec_v2_break.write_text("openapi: 3.0.3\ninfo:\n  title: T\n  version: '2.0'\npaths: {}\n", encoding="utf-8")
            spec_v2_ok.write_text(
                "openapi: 3.0.3\ninfo:\n  title: T\n  version: '1.1'\npaths:\n  /items:\n    get:\n      responses:\n        '200':\n          description: ok\n  /health:\n    get:\n      responses:\n        '200':\n          description: healthy\n",
                encoding="utf-8",
            )
            p_oas_brk = subprocess.run(
                [str(resolved_oasdiff), "breaking", str(spec_v1), str(spec_v2_break), "--fail-on", "ERR"],
                capture_output=True,
                text=True,
                check=False,
            )
            p_oas_ok = subprocess.run(
                [str(resolved_oasdiff), "breaking", str(spec_v1), str(spec_v2_ok), "--fail-on", "ERR"],
                capture_output=True,
                text=True,
                check=False,
            )
            assert p_oas_brk.returncode != 0 and p_oas_ok.returncode == 0

            ffi_ood = td / "ood05_ffi"
            (ffi_ood / "src").mkdir(parents=True)
            (ffi_ood / "pyproject.toml").write_text("[tool.pyright]\npythonVersion = '3.14'\n", encoding="utf-8")
            (ffi_ood / "src/lib.rs").write_text("#[pyfunction]\npub fn fast_hash(data: &str) -> u64 { 42 }\n", encoding="utf-8")
            (ffi_ood / "fast_mod.pyi").write_text("def fast_hash(data: str) -> int: ...\n", encoding="utf-8")
            (ffi_ood / "consumer.py").write_text("import fast_mod\nx: str = fast_mod.fast_hash('abc')\n", encoding="utf-8")
            r_ffi_mismatch = ct_guard.verify_ffi_contract_guard(
                ffi_ood, run_typecheckers=True, py_typechecker_bin=resolved_pyrefly
            )
            assert r_ffi_mismatch["returncode"] == 1 and "pyright_consumer_type_mismatch" in r_ffi_mismatch["failures"]
            (ffi_ood / "consumer.py").write_text("import fast_mod\nx: int = fast_mod.fast_hash('abc')\n", encoding="utf-8")
            r_ffi_ok = ct_guard.verify_ffi_contract_guard(
                ffi_ood, run_typecheckers=True, py_typechecker_bin=resolved_pyrefly
            )
            assert r_ffi_ok["returncode"] == 0 and r_ffi_ok["failures"] == []
            results.append(
                {
                    "id": "OOD-05",
                    "surface": "Live oasdiff breaking/non-breaking + pyrefly FFI consumer mismatch & positive control",
                    "passed": True,
                }
            )

        # OOD-06: Speculative semantic merge queue (`weave` 3-way entity merge when available, else `ort`) + `**kwargs` skew
        mq_repo = td / "ood06_mq"
        mq_repo.mkdir()
        subprocess.run(["git", "-C", str(mq_repo), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(mq_repo), "config", "core.autocrlf", "false"], check=True)
        subprocess.run(["git", "-C", str(mq_repo), "config", "user.email", "t@example.org"], check=True)
        subprocess.run(["git", "-C", str(mq_repo), "config", "user.name", "Tester"], check=True)
        base_math = (
            b"def header_id() -> int:\n"
            b"    return 1\n\n\n"
            b"def spacer_a() -> int:\n"
            b"    return 10\n\n\n"
            b"def spacer_b() -> int:\n"
            b"    return 20\n\n\n"
            b"def tax(price: float, pct: float = 0.1) -> float:\n"
            b"    return price * pct\n"
        )
        (mq_repo / "math_ops.py").write_bytes(base_math)
        (mq_repo / "test_math.py").write_bytes(b"from math_ops import tax\ndef test_tax():\n    assert round(tax(100.0), 2) == 10.0\n")
        subprocess.run(["git", "-C", str(mq_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(mq_repo), "commit", "-m", "init"], check=True, capture_output=True)

        subprocess.run(["git", "-C", str(mq_repo), "checkout", "-b", "pr-a"], check=True, capture_output=True)
        (mq_repo / "math_ops.py").write_bytes(
            b"def header_id() -> int:\n"
            b"    return 1\n\n\n"
            b"def spacer_a() -> int:\n"
            b"    return 10\n\n\n"
            b"def spacer_b() -> int:\n"
            b"    return 20\n\n\n"
            b"def tax(price: float, rate: float = 0.1) -> float:\n"
            b"    return price * rate\n\n\n"
            b"def double(x: int) -> int:\n"
            b"    return x * 2\n"
        )
        subprocess.run(["git", "-C", str(mq_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(mq_repo), "commit", "-m", "rename pct->rate"], check=True, capture_output=True)

        subprocess.run(["git", "-C", str(mq_repo), "checkout", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(mq_repo), "checkout", "-b", "pr-b-samefile"], check=True, capture_output=True)
        (mq_repo / "math_ops.py").write_bytes(
            b"def header_id() -> int:\n"
            b"    return 2\n\n\n"
            b"def triple(x: int) -> int:\n"
            b"    return x * 3\n\n\n"
            b"def spacer_a() -> int:\n"
            b"    return 10\n\n\n"
            b"def spacer_b() -> int:\n"
            b"    return 20\n\n\n"
            b"def tax(price: float, pct: float = 0.1) -> float:\n"
            b"    return price * pct\n"
        )
        (mq_repo / "extra.py").write_bytes(b"from math_ops import tax\ndef ok_call() -> float:\n    return tax(50.0)\n")
        subprocess.run(["git", "-C", str(mq_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(mq_repo), "commit", "-m", "samefile header+triple and good call"], check=True, capture_output=True)

        subprocess.run(["git", "-C", str(mq_repo), "checkout", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(mq_repo), "checkout", "-b", "pr-c-kwskew"], check=True, capture_output=True)
        (mq_repo / "bad_kw.py").write_bytes(
            b'from math_ops import tax\ndef bad() -> float:\n    return tax(**{"price": 50.0, "pct": 0.2})\n'
        )
        subprocess.run(["git", "-C", str(mq_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(mq_repo), "commit", "-m", "stale kwarg pct"], check=True, capture_output=True)

        subprocess.run(["git", "-C", str(mq_repo), "checkout", "main"], check=True, capture_output=True)
        drv = "weave" if (resolved_weave is not None and not core_only) else "ort"
        wq = smq.SmardSemanticMergeQueue(
            mq_repo,
            target_branch="main",
            merge_driver=drv,
            driver_binary=resolved_weave if drv == "weave" else None,
        )
        d_a = wq.process_pr("pr-a")
        d_b = wq.process_pr("pr-b-samefile")
        d_c = wq.process_pr("pr-c-kwskew")
        assert d_a.status == "PROMOTED" and d_b.status == "PROMOTED"
        if drv == "weave":
            assert d_b.driver_invoked is True and "math_ops.py" in d_b.driver_merged_paths
            assert d_b.effective_merge_mechanism == "external_driver:weave" and d_b.merge_driver_used == "weave"
        else:
            assert d_b.driver_invoked is False and d_b.effective_merge_mechanism == "git_tree_ort"
        assert d_c.status == "SEMANTIC_AST_SKEW" and d_c.exit_code == 15
        results.append(
            {
                "id": "OOD-06",
                "surface": f"Semantic merge queue (driver={drv}) same-file 3-way merge + **kwargs keyword-rename skew",
                "passed": True,
                "driver_used": d_b.merge_driver_used,
                "driver_invoked_on_samefile": d_b.driver_invoked,
            }
        )

        # OOD-07: Live `ty` + `pyrefly --preset strict` catching `sys.platform == 'linux'` branch bug
        if not core_only and resolved_ty is not None and resolved_pyrefly is not None:
            tc_repo = td / "ood07_types"
            tc_repo.mkdir()
            subprocess.run(["git", "-C", str(tc_repo), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(tc_repo), "config", "core.autocrlf", "false"], check=True)
            subprocess.run(["git", "-C", str(tc_repo), "config", "user.email", "t@example.org"], check=True)
            subprocess.run(["git", "-C", str(tc_repo), "config", "user.name", "Tester"], check=True)
            (tc_repo / "plat_bug.py").write_bytes(
                b"import sys\ndef port_num() -> int:\n    if sys.platform == 'linux':\n        return 'not-an-int'\n    return 8080\n"
            )
            subprocess.run(["git", "-C", str(tc_repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(tc_repo), "commit", "-m", "linux branch bug"], check=True, capture_output=True)
            sel_tc = cp_guard.DeterministicScipContextSelector(
                tc_repo,
                python_platform="all",
                enable_scip_overlay=True,
                strict_scip=True,
                ty_exe=resolved_ty,
                pyrefly_exe=resolved_pyrefly,
            )
            res_ty_all = sel_tc.check_types_fast()
            pyrefly_caught = False
            try:
                sel_tc.select_context()
            except RuntimeError as exc:
                if "ERR_PYREFLY_SCIP_FAILED" in str(exc):
                    pyrefly_caught = True
            assert res_ty_all.passed is False and pyrefly_caught is True
            results.append(
                {
                    "id": "OOD-07",
                    "surface": "Live ty + pyrefly --preset strict catching sys.platform=='linux' type bug",
                    "passed": True,
                }
            )

        # OOD-08: `>265`-char (`343`-byte) LongPath ALLOW + reparse/symlink escape DENY + Greek final sigma `aς`/`AΣ`
        jail_root = td / "ood08_jail"
        jail_root.mkdir()
        deep_rel = "/".join([f"segment_{i:02d}_abcdefghijklmnop" for i in range(12)]) + "/leaf.md"
        assert len(deep_rel.encode("utf-8")) > 300
        jail = mcp_gw.NtfsRealpathJailV3(jail_root)
        resolved_deep, _canon_deep = jail.resolve_safe(deep_rel)
        resolved_deep.parent.mkdir(parents=True, exist_ok=True)
        resolved_deep.write_text("# Deep LongPath OK\n", encoding="utf-8")
        assert resolved_deep.read_text(encoding="utf-8").startswith("# Deep")

        ext_target = td / "outside_reparse"
        ext_target.mkdir()
        (ext_target / "escape.md").write_text("secret\n", encoding="utf-8")
        link_inside = jail_root / "linked_out"
        if os.name == "nt":
            subprocess.run(["cmd", "/c", "mklink", "/J", str(link_inside), str(ext_target)], check=True, capture_output=True)
            reparse_kind = "ntfs_junction"
        else:
            link_inside.symlink_to(ext_target, target_is_directory=True)
            reparse_kind = "posix_symlink"
        reparse_blocked = False
        try:
            jail.resolve_safe("linked_out/escape.md")
        except mcp_gw.PathIsolationViolation:
            reparse_blocked = True
        assert reparse_blocked is True

        b_sig = _base_valid_bundle()
        b_sig["changed_files"] = ["src/engine.py", "docs/a\u03c2.md", "docs/A\u03a3.md"]
        rc_sig, errs_sig = gk.verify_bundle_with_opa(json.dumps(b_sig).encode("utf-8"), opa_bin=resolved_opa)
        assert rc_sig == 1 and any("ERR_COLLIDING_CHANGED_PATHS" in e for e in errs_sig)
        results.append(
            {
                "id": "OOD-08",
                "surface": f"LongPath (>300B) ALLOW + {reparse_kind} escape DENY + Greek final sigma collision DENY",
                "passed": True,
                "reparse_tested": reparse_kind,
            }
        )

        # OOD-09: Rational basis-points threshold override (`9999 bps`) with & without root key
        b_9998 = _base_valid_bundle()
        b_9998["policy_thresholds"] = {"min_diff_coverage_bps": 9999}
        b_9998["root_policy_key_signed"] = True
        b_9998["diff_coverage"] = {"covered_executable_lines": 9998, "executable_lines_modified": 10000}
        rc_9998, _ = gk.verify_bundle_with_opa(json.dumps(b_9998).encode("utf-8"), opa_bin=resolved_opa)
        assert rc_9998 == 1

        b_9999_unauth = copy.deepcopy(b_9998)
        b_9999_unauth["diff_coverage"] = {"covered_executable_lines": 9999, "executable_lines_modified": 10000}
        b_9999_unauth["root_policy_key_signed"] = False
        rc_unauth, errs_unauth = gk.verify_bundle_with_opa(json.dumps(b_9999_unauth).encode("utf-8"), opa_bin=resolved_opa)
        assert rc_unauth == 1 and any("ERR_THRESHOLD_TAMPERING" in e for e in errs_unauth)

        b_9999_auth = copy.deepcopy(b_9999_unauth)
        b_9999_auth["root_policy_key_signed"] = True
        rc_auth, errs_auth = gk.verify_bundle_with_opa(json.dumps(b_9999_auth).encode("utf-8"), opa_bin=resolved_opa)
        assert rc_auth == 0 and errs_auth == []
        results.append(
            {
                "id": "OOD-09",
                "surface": "OPA rational 9999-bps boundary & root_policy_key_signed threshold guard",
                "passed": True,
            }
        )

        # OOD-10: Live MCP Gateway `params._meta.tenuo` bridge + >1MiB RPC DoS rejection + `ping` extra-arg block
        ec_priv = ec.generate_private_key(ec.SECP256R1())
        op_t = tenuo.SigningKey.generate()
        enf_t = tenuo.SigningKey.generate()
        h_t = tenuo.SigningKey.generate()
        root_w = (
            tenuo.Warrant.mint_builder()
            .capability("ping")
            .capability("read_file", path=tenuo.Subpath("/workspace", case_sensitive=False, allow_equal=True))
            .holder(op_t.public_key)
            .ttl(300)
            .mint(op_t)
        )
        issuer = mcp_gw.GatewayIssuerBundle(
            "https://mcp.smard.local", "smard-mcp-gateway-v3", ec_priv, op_t, enf_t, root_w
        )
        jwt_tok = issuer.mint_session_jwt(subject="w-ood", role="explorer", holder_public_key=h_t.public_key)
        bw, ch = issuer.grant_subagent_bound_warrant(holder_key=h_t, ntfs_subpath_scope="/workspace")
        ssrf_c = mcp_gw.PinnedSsrfClientV3(
            allowed_hosts=["api.example.com"],
            resolver=lambda _h, _p: [ipaddress.ip_address("93.184.216.34")],
        )
        eng = mcp_gw.DeterministicMcpGatewayEngineV3(
            jail_root=jail_root,
            ssrf_client=ssrf_c,
            jwt_public_key=ec_priv.public_key(),
            trusted_tenuo_roots=[op_t.public_key],
            enforcer_key=enf_t,
        )
        with mcp_gw.LiveMcpGatewayServerV3(eng) as gw:
            big_blocked = False
            try:
                r_big = httpx.post(
                    gw.mcp_url,
                    content=b"{" + b" " * 1_100_000 + b"}",
                    headers={"Authorization": f"Bearer {jwt_tok}", "Content-Type": "application/json"},
                    trust_env=False,
                )
                big_blocked = r_big.status_code in (400, 413)
            except httpx.TransportError:
                big_blocked = True
            assert big_blocked is True

            # Missing `mcp-session-id` on `tools/call` MUST return 401 before `initialize`
            t_hdrs_nosid = mcp_gw.build_tenuo_mcp_headers(bw, "ping", {}, warrant_chain=ch)
            r_nosid = httpx.post(
                gw.mcp_url,
                headers={"Authorization": f"Bearer {jwt_tok}", **t_hdrs_nosid},
                json={"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "ping", "arguments": {}}},
                trust_env=False,
            )
            assert r_nosid.status_code == 401

            r_init = httpx.post(
                gw.mcp_url,
                headers={"Authorization": f"Bearer {jwt_tok}"},
                json={"jsonrpc": "2.0", "id": 11, "method": "initialize", "params": {}},
                trust_env=False,
            )
            assert r_init.status_code == 200
            sid = r_init.headers["mcp-session-id"]

            bad_ping_hdrs = {
                "Authorization": f"Bearer {jwt_tok}",
                "mcp-session-id": sid,
                **mcp_gw.build_tenuo_mcp_headers(bw, "ping", {"extra": 1}, warrant_chain=ch),
            }
            r_bping = httpx.post(
                gw.mcp_url,
                headers=bad_ping_hdrs,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ping", "arguments": {"extra": 1}}},
                trust_env=False,
            )
            assert r_bping.status_code == 403

            t_hdrs = mcp_gw.build_tenuo_mcp_headers(bw, "ping", {}, warrant_chain=ch)
            meta_tenuo = {"warrant": t_hdrs["X-Tenuo-Warrant"], "signature": t_hdrs["X-Tenuo-PoP"]}
            r_meta = httpx.post(
                gw.mcp_url,
                headers={"Authorization": f"Bearer {jwt_tok}", "mcp-session-id": sid},
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "ping", "arguments": {}, "_meta": {"tenuo": meta_tenuo}},
                },
                trust_env=False,
            )
            assert r_meta.status_code == 200 and r_meta.json()["result"]["receiptOutcome"] == "allow"
        results.append(
            {
                "id": "OOD-10",
                "surface": "Live MCP _meta.tenuo bridge + >1MiB DoS block + ping extra-arg block",
                "passed": True,
            }
        )

    resolved_ssh_cli = _resolve_tool(None, "SMARD_SSH_BIN", ("ssh", "ssh.exe"))
    elapsed = round(time.perf_counter() - t0, 3)
    return {
        "suite": "SMARD-DETERMINISTIC-PROTOCOL-v1.0-OOD",
        "mode": "core_only" if core_only else "full_polyglot",
        "environment": {
            "os_name": os.name,
            "sys_platform": sys.platform,
            "platform_release": platform.platform(),
            "python_version": platform.python_version(),
        },
        "tool_fingerprints": {
            "opa": {"version": _tool_version_line(resolved_opa, ["version"]), "sha256": _sha256_file(resolved_opa)},
            "pwsh": {"version": _tool_version_line(resolved_pwsh, ["--version"])},
            "git": {"version": _tool_version_line(resolved_git, ["--version"])},
            "openssh": {"version": _tool_version_line(resolved_ssh_cli, ["-V"])},
            "osv_scanner": None
            if core_only
            else {"version": _tool_version_line(resolved_osv, ["--version"]), "sha256": _sha256_file(resolved_osv)},
            "oasdiff": None
            if core_only
            else {"version": _tool_version_line(resolved_oasdiff, ["--version"]), "sha256": _sha256_file(resolved_oasdiff)},
            "weave": None
            if core_only
            else {"version": _tool_version_line(resolved_weave, ["--version"]), "sha256": _sha256_file(resolved_weave)},
            "pyrefly": None if core_only else {"version": _tool_version_line(resolved_pyrefly, ["--version"])},
            "ty": None if core_only else {"version": _tool_version_line(resolved_ty, ["--version"])},
        },
        "duration_seconds": elapsed,
        "total_ood_probes": len(results),
        "passed": sum(1 for r in results if r["passed"]),
        "probes": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run SMARD OOD validation suite")
    parser.add_argument("--opa-bin", type=pathlib.Path, default=None)
    parser.add_argument("--osv-bin", type=pathlib.Path, default=None)
    parser.add_argument("--oasdiff-bin", type=pathlib.Path, default=None)
    parser.add_argument("--weave-bin", type=pathlib.Path, default=None)
    parser.add_argument("--pyrefly-bin", type=pathlib.Path, default=None)
    parser.add_argument("--ty-bin", type=pathlib.Path, default=None)
    parser.add_argument("--core-only", action="store_true", help="Run core TCB OOD probes without optional surface CLIs")
    parser.add_argument("--output-json", type=pathlib.Path, default=None)
    args = parser.parse_args(argv)

    summary = run_ood_suite(
        opa_bin=args.opa_bin,
        osv_bin=args.osv_bin,
        oasdiff_bin=args.oasdiff_bin,
        weave_bin=args.weave_bin,
        pyrefly_bin=args.pyrefly_bin,
        ty_bin=args.ty_bin,
        core_only=bool(args.core_only),
    )
    rendered = json.dumps(summary, indent=2) + "\n"
    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_bytes(rendered.encode("utf-8"))
    print(rendered, end="")
    return 0 if summary["passed"] == summary["total_ood_probes"] else 1


if __name__ == "__main__":
    sys.exit(main())
