#!/usr/bin/env python3
"""
Authenticated PR Evidence Bundle Assembler (protocol/build_evidence_bundle.py).

Remediated guarantees (A1 + A2 + A3 + A4 + A5 + A6 + Section 4 Residuals):
1. Zero unauthenticated caller overrides:
   - Removes `--covered-lines` / `--modified-lines` CLI flags and binds `diff_coverage` strictly
     from verified Zone-2 DSSE v2 receipts (`verify_dsse_ci_test_attestation(..., require_v2_claims=True)`),
     cross-checked against actual modified executable Python lines computed from `git diff -U0` + AST.
   - Forbids `requires_ratification=False` downgrade whenever protected governance or normative
     paths (`docs/requirements/**`, `docs/adr/**`, `docs/decisions/**`, `protocol/**`, etc.) change.
2. Purpose-separated sovereign SSHSIG verification:
   - Distinguishes `smard-pr-ratification-v1` (`ratification_sig_path`) from
     `smard-root-policy-override-v1` (`root_policy_sig_path`) in BOTH the canonical signed JSON
     `"purpose"` field AND the OpenSSH `SSHSIG` namespace (`trust-policy.json` `namespaces`),
     preventing signature replay across ceremonies.
3. Real candidate-blob collectors & mandatory `surface_collectors` status map:
   - Executes all 11 governed collectors from `trusted_root` over immutable candidate Git blobs
     (`python_ast_and_layers`, `untrusted_sinks`, `powershell_ast_and_lock` with `-TargetListJson` +
     `pwsh-ast.lock.json`, `gha_workflows_and_actions` with candidate `blob_loader`,
     `dependency_lockfiles_osv` via `contract_guard`, `contracts_openapi_ffi_schemas`,
     `doc_derivation_bridge`, `codeowners_governance`, `worktree_self_containment`,
     `trojan_unicode`, and `secrets_hygiene`).
   - Never awards `analyzed_code_units` credit to `.ts/.js/.rs` files unless a real semantic
     analyzer succeeded on them.
"""
from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

import jsonschema

PROTOCOL_DIR = pathlib.Path(__file__).resolve().parent
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402
import verify_attestation as va  # noqa: E402

CODE_TARGET_EXTS: frozenset[str] = frozenset({
    ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".cts", ".mts", ".rs", ".ps1", ".psm1", ".psd1",
})

PR_RATIFICATION_PURPOSE = "smard-pr-ratification-v1"
ROOT_POLICY_OVERRIDE_PURPOSE = "smard-root-policy-override-v1"


def _load_trusted_guard_module(trusted_root: pathlib.Path, guard_stem: str) -> Any:
    cand_path = trusted_root / "protocol/guards" / f"{guard_stem}.py"
    if not cand_path.is_file():
        cand_path = PROTOCOL_DIR / "guards" / f"{guard_stem}.py"
    if not cand_path.is_file():
        raise FileNotFoundError(f"Trusted guard module not found: {cand_path}")
    spec = importlib.util.spec_from_file_location(f"_smard_trusted_{guard_stem}", cand_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load spec for trusted guard: {cand_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _git_bytes(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "core.quotePath=false", *args],
        capture_output=True,
        check=False,
    )


def _git_text(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "core.quotePath=false", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _read_candidate_blob(repo: pathlib.Path, commit_sha: str, rel_posix: str) -> bytes | None:
    clean_rel = rel_posix.replace("\\", "/")
    while clean_rel.startswith("./"):
        clean_rel = clean_rel[2:]
    clean_rel = clean_rel.lstrip("/")
    p = _git_bytes(repo, "show", f"{commit_sha}:{clean_rel}")
    return p.stdout if p.returncode == 0 else None


def _list_commit_paths(repo: pathlib.Path, commit_sha: str) -> list[str]:
    p = _git_bytes(repo, "ls-tree", "-r", "--name-only", "-z", commit_sha)
    if p.returncode != 0:
        return []
    out: list[str] = []
    for raw in p.stdout.split(b"\x00"):
        if raw:
            try:
                out.append(raw.decode("utf-8"))
            except UnicodeDecodeError:
                continue
    return sorted(out)


def _is_trivial_init_py(raw_bytes: bytes) -> bool:
    try:
        txt = raw_bytes.decode("utf-8-sig")
        tree = ast.parse(txt)
    except (UnicodeDecodeError, SyntaxError):
        return False
    for stmt in tree.body:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and (
            isinstance(stmt.value.value, str) or stmt.value.value is Ellipsis
        ):
            continue
        return False
    return True


def _executable_statement_lines(py_source: str) -> set[int]:
    """Return 1-based line numbers containing executable statements (excluding docstrings, `pass`, `...`)."""
    try:
        tree = ast.parse(py_source.lstrip("\ufeff"))
    except SyntaxError:
        return set()

    exec_lines: set[int] = set()

    def _walk_body(stmts: list[ast.stmt]) -> None:
        for idx, st in enumerate(stmts):
            if idx == 0 and isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
                continue
            if isinstance(st, ast.Pass):
                continue
            if isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and st.value.value is Ellipsis:
                continue
            if hasattr(st, "lineno"):
                exec_lines.add(st.lineno)
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for dec in st.decorator_list:
                    if hasattr(dec, "lineno"):
                        exec_lines.add(dec.lineno)
                _walk_body(st.body)
            elif isinstance(st, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                _walk_body(st.body)
                _walk_body(st.orelse)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                _walk_body(st.body)
            elif isinstance(st, ast.Try) or (hasattr(ast, "TryStar") and isinstance(st, ast.TryStar)):
                _walk_body(st.body)
                for h in st.handlers:
                    if hasattr(h, "lineno"):
                        exec_lines.add(h.lineno)
                    _walk_body(h.body)
                _walk_body(st.orelse)
                _walk_body(st.finalbody)
            elif isinstance(st, ast.Match):
                for c in st.cases:
                    _walk_body(c.body)

    _walk_body(tree.body)
    return exec_lines


def compute_modified_executable_py_lines(
    repo: pathlib.Path,
    base_sha40: str,
    cand_sha40: str,
    changed_files: list[str],
) -> int:
    """Compute modified/added executable Python lines in production files via `git diff -U0` + AST."""
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(?P<start>\d+)(?:,(?P<count>\d+))? @@")
    total_modified = 0

    for rel_f in changed_files:
        canon, susp = gk.canonicalize_repo_path_ntfs(rel_f)
        if susp or not canon or not canon.endswith(".py") or canon.startswith("tests/"):
            continue
        raw_blob = _read_candidate_blob(repo, cand_sha40, rel_f)
        if raw_blob is None:
            continue
        if canon.rsplit("/", 1)[-1] == "__init__.py" and _is_trivial_init_py(raw_blob):
            continue
        try:
            src_txt = raw_blob.decode("utf-8-sig")
        except UnicodeDecodeError:
            continue
        exec_lns = _executable_statement_lines(src_txt)
        if not exec_lns:
            continue

        p_diff = _git_text(repo, "diff", "-U0", base_sha40, cand_sha40, "--", rel_f)
        if p_diff.returncode != 0:
            continue
        changed_lns: set[int] = set()
        for ln in p_diff.stdout.splitlines():
            m = hunk_re.match(ln)
            if m:
                start = int(m.group("start"))
                cnt = int(m.group("count")) if m.group("count") is not None else 1
                for lno in range(start, start + cnt):
                    changed_lns.add(lno)
        total_modified += len(exec_lns & changed_lns)

    return total_modified


def scan_python_untrusted_sinks(source: str, rel_posix: str) -> list[str]:
    """Detect dangerous untrusted command/deserialization sinks in non-TCB Python code."""
    try:
        tree = ast.parse(source.lstrip("\ufeff"))
    except SyntaxError:
        return []

    direct_shell_aliases: set[str] = set()
    direct_deser_aliases: set[str] = set()
    yaml_load_aliases: set[str] = set()
    yaml_unsafe_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for al in node.names:
                bound = al.asname or al.name
                if node.module in {"os", "posix", "nt"} and al.name in {"system", "popen"}:
                    direct_shell_aliases.add(bound)
                elif node.module in {"pickle", "marshal"} and al.name in {"loads", "load"}:
                    direct_deser_aliases.add(bound)
                elif node.module == "yaml" and al.name == "unsafe_load":
                    yaml_unsafe_aliases.add(bound)
                elif node.module == "yaml" and al.name == "load":
                    yaml_load_aliases.add(bound)

    findings: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        # `subprocess.run(..., shell=True)` / `shell=1`
        if any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and bool(kw.value.value) is True
            for kw in node.keywords
        ):
            findings.append(f"{rel_posix}:{node.lineno}:SUBPROCESS_SHELL_TRUE")
        if isinstance(func, ast.Name):
            if func.id in direct_shell_aliases:
                findings.append(f"{rel_posix}:{node.lineno}:OS_SHELL_SINK:{func.id}")
            elif func.id in direct_deser_aliases:
                findings.append(f"{rel_posix}:{node.lineno}:UNSAFE_DESERIALIZATION:{func.id}")
            elif func.id in yaml_unsafe_aliases:
                findings.append(f"{rel_posix}:{node.lineno}:YAML_UNSAFE_LOAD")
            elif func.id in yaml_load_aliases:
                has_safe_loader = any(
                    kw.arg == "Loader"
                    and (
                        (isinstance(kw.value, ast.Name) and "Safe" in kw.value.id)
                        or (isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr)
                    )
                    for kw in node.keywords
                )
                if not has_safe_loader:
                    findings.append(f"{rel_posix}:{node.lineno}:YAML_LOAD_WITHOUT_SAFE_LOADER")
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            pair = (func.value.id, func.attr)
            if pair in {("os", "system"), ("os", "popen"), ("commands", "getoutput")}:
                findings.append(f"{rel_posix}:{node.lineno}:OS_SHELL_SINK:{pair[0]}.{pair[1]}")
            elif pair in {("pickle", "loads"), ("pickle", "load"), ("marshal", "loads"), ("marshal", "load")}:
                findings.append(f"{rel_posix}:{node.lineno}:UNSAFE_DESERIALIZATION:{pair[0]}.{pair[1]}")
            elif pair == ("yaml", "unsafe_load"):
                findings.append(f"{rel_posix}:{node.lineno}:YAML_UNSAFE_LOAD")
            elif pair == ("yaml", "load"):
                has_safe_loader = any(
                    kw.arg == "Loader"
                    and (
                        (isinstance(kw.value, ast.Name) and "Safe" in kw.value.id)
                        or (isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr)
                    )
                    for kw in node.keywords
                )
                if not has_safe_loader:
                    findings.append(f"{rel_posix}:{node.lineno}:YAML_LOAD_WITHOUT_SAFE_LOADER")
    return sorted(set(findings))


def _check_codeowners_coverage(trusted_root: pathlib.Path, changed_files: list[str]) -> list[str]:
    codeowners_path = trusted_root / ".github/CODEOWNERS"
    if not codeowners_path.is_file():
        return [f"missing_codeowners:{f}" for f in changed_files]
    has_wildcard_owner = False
    prefixes: list[str] = []
    for line in codeowners_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 2 or not any(p.startswith("@") for p in parts[1:]):
            continue
        pat = parts[0]
        if pat == "*":
            has_wildcard_owner = True
        else:
            prefixes.append(pat.lstrip("/"))
    if has_wildcard_owner:
        return []
    unowned: list[str] = []
    for f in changed_files:
        if not any(f == pref.rstrip("/") or f.startswith(pref.rstrip("/") + "/") for pref in prefixes):
            unowned.append(f"unowned:{f}")
    return unowned


def build_sovereign_binding_message(
    *,
    purpose: str,
    repository_slug: str,
    base_sha40: str,
    cand_sha40: str,
    cand_tree_sha40: str,
    policy_manifest_sha256: str,
) -> bytes:
    """Build canonical purpose-separated payload signed by Operator detached SSHSIG."""
    return json.dumps(
        {
            "protocol": "SMARD-DETERMINISTIC-PROTOCOL-v1.0",
            "purpose": purpose,
            "repository": repository_slug,
            "base_commit_sha40": base_sha40.lower(),
            "candidate_commit_sha40": cand_sha40.lower(),
            "candidate_tree_sha40": cand_tree_sha40.lower(),
            "policy_manifest_sha256": policy_manifest_sha256.lower(),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _make_collector_status(
    *,
    applicable: bool,
    failed: bool,
    finding_count: int,
    clean_reason: str,
    finding_reason: str,
    na_reason: str = "no_matching_files_in_diff",
    fail_reason: str = "collector_execution_or_tool_error",
) -> dict[str, str]:
    if failed:
        return {"status": "not_executed_or_failed", "reason": fail_reason}
    if not applicable:
        return {"status": "not_applicable", "reason": na_reason}
    if finding_count > 0:
        return {"status": "executed_with_findings", "reason": finding_reason}
    return {"status": "executed_clean", "reason": clean_reason}


def _is_gha_path(canon: str) -> bool:
    if (canon.startswith(".github/workflows/") or canon.startswith(".github/actions/")) and canon.endswith((".yml", ".yaml")):
        return True
    return canon.rsplit("/", 1)[-1] in {"action.yml", "action.yaml"}


def _is_lock_or_manifest_canon(canon: str) -> bool:
    fname = canon.rsplit("/", 1)[-1]
    if fname in {
        "package-lock.json",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "cargo.lock",
        "package.json",
        "pyproject.toml",
        "cargo.toml",
    }:
        return True
    return fname.endswith(".txt") and fname.startswith(("requirements", "constraints"))


def assemble_authenticated_pr_bundle(
    *,
    repo_root: pathlib.Path,
    trusted_root: pathlib.Path,
    repository_slug: str,
    base_ref: str,
    candidate_ref: str,
    trusted_verifier_origin: str = "protected_base_branch",
    builder_identity: str = "smard_trusted_ci_collector_v2",
    dsse_attestation_path: pathlib.Path | None = None,
    ratification_sig_path: pathlib.Path | None = None,
    root_policy_sig_path: pathlib.Path | None = None,
    requires_ratification: bool | None = None,
    forbidden_python_layers: tuple[str, ...] = (),
    pwsh_gate_ps1: pathlib.Path | None = None,
    osv_bin: pathlib.Path | None = None,
    oasdiff_bin: pathlib.Path | None = None,
) -> dict[str, Any]:
    """
    Build an authenticated PR bundle strictly from verified Git commits/trees,
    trusted base-branch policy/manifest, purpose-separated OpenSSH & DSSE v2 verifications,
    and all 11 real candidate-tree blob collectors.
    """
    if trusted_verifier_origin not in {"protected_base_branch", "pinned_trusted_root"}:
        raise ValueError("ERR_UNTRUSTED_VERIFIER_ORIGIN: Verifier must originate from protected base or pinned root.")

    scanner_errors: list[str] = []

    # 1. Verify trusted TCB manifest integrity before trusting local policy/trust files
    man_res = va.verify_tcb_release_manifest(trusted_root, require_operator_signature=False)
    if not man_res.ok or not man_res.manifest_sha256:
        scanner_errors.extend([f"tcb_manifest:{e}" for e in man_res.errors] or ["tcb_manifest:invalid"])
    policy_manifest_sha256 = man_res.manifest_sha256 or ("0" * 64)

    trust_policy_path = trusted_root / "protocol/trust/trust-policy.json"
    if not trust_policy_path.is_file():
        raise RuntimeError(f"ERR_MISSING_TRUST_POLICY: {trust_policy_path}")
    trust_policy = json.loads(trust_policy_path.read_text(encoding="utf-8"))
    min_bps = int(trust_policy.get("policy_thresholds", {}).get("min_diff_coverage_bps", 10000))

    z3_cfg = trust_policy.get("trust_zones", {}).get("zone_3_operator_sovereign", {})
    op_pubkeys: list[str] = list(z3_cfg.get("authorized_public_keys_openssh", []))
    root_pubkeys: list[str] = list(z3_cfg.get("authorized_root_policy_keys_openssh") or op_pubkeys)
    ns_map = z3_cfg.get("namespaces", {}) if isinstance(z3_cfg.get("namespaces"), dict) else {}
    pr_rat_ns = str(ns_map.get("pr_ratification", "smard-pr-ratification-v1"))
    root_pol_ns = str(ns_map.get("root_policy_override", "smard-root-policy-override-v1"))
    if pr_rat_ns == root_pol_ns:
        scanner_errors.append(f"ERR_NON_DISJOINT_SSHSIG_NAMESPACES:{pr_rat_ns}")

    z2_cfg = trust_policy.get("trust_zones", {}).get("zone_2_ephemeral_ci", {})
    ci_pubkeys_hex: list[str] = list(z2_cfg.get("authorized_ci_ed25519_public_keys_hex", []))
    require_oidc = bool(z2_cfg.get("require_oidc_jwt", False))
    oidc_jwks: list[dict[str, Any]] = list(z2_cfg.get("oidc_jwks", []))
    required_step_name: str | None = z2_cfg.get("required_step_name") if isinstance(z2_cfg.get("required_step_name"), str) else None

    # 2. Resolve exact Git base commit, candidate commit, and candidate tree SHA-40
    p_base = _git_text(repo_root, "rev-parse", "--verify", f"{base_ref}^{{commit}}")
    p_cand = _git_text(repo_root, "rev-parse", "--verify", f"{candidate_ref}^{{commit}}")
    if p_base.returncode != 0:
        raise ValueError(f"ERR_INVALID_BASE_REF: {base_ref} ({p_base.stderr.strip()})")
    if p_cand.returncode != 0:
        raise ValueError(f"ERR_INVALID_CANDIDATE_REF: {candidate_ref} ({p_cand.stderr.strip()})")
    base_sha40 = p_base.stdout.strip().lower()
    cand_sha40 = p_cand.stdout.strip().lower()

    p_tree = _git_text(repo_root, "rev-parse", "--verify", f"{cand_sha40}^{{tree}}")
    if p_tree.returncode != 0:
        raise ValueError(f"ERR_INVALID_CANDIDATE_TREE: {cand_sha40}")
    cand_tree_sha40 = p_tree.stdout.strip().lower()

    # 3. Authoritative NUL-delimited changed_files from Git diff-tree
    p_diff = _git_bytes(repo_root, "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", base_sha40, cand_sha40)
    if p_diff.returncode != 0:
        raise ValueError(f"ERR_GIT_DIFF_TREE_FAILED: {p_diff.stderr.decode('utf-8', 'replace').strip()}")

    changed_files: list[str] = []
    for raw_entry in p_diff.stdout.split(b"\x00"):
        if not raw_entry:
            continue
        try:
            changed_files.append(raw_entry.decode("utf-8"))
        except UnicodeDecodeError:
            scanner_errors.append(f"ERR_NON_UTF8_DIFF_PATH:{raw_entry.hex()}")

    if not changed_files:
        scanner_errors.append("ERR_EMPTY_DIFF: No changed files between base and candidate commits.")
        changed_files = ["__empty_diff_invalid__"]

    # Non-downgradeable ratification requirement on protected or normative paths
    touches_protected = any(gk.is_protected_path_ntfs_safe(f) for f in changed_files)
    touches_normative_doc = any(
        f.replace("\\", "/").lower().startswith(("docs/requirements/", "docs/adr/", "docs/decisions/", "protocol/"))
        for f in changed_files
    )
    mandatory_ratification = touches_protected or touches_normative_doc
    if mandatory_ratification and requires_ratification is False:
        scanner_errors.append("ERR_RATIFICATION_DOWNGRADE_ATTEMPTED: Protected/normative changes cannot set requires_ratification=False.")
    effective_requires_ratification = bool(mandatory_ratification or bool(requires_ratification))

    # 4. Purpose-separated detached OpenSSH signature verification
    pr_rat_message = build_sovereign_binding_message(
        purpose=PR_RATIFICATION_PURPOSE,
        repository_slug=repository_slug,
        base_sha40=base_sha40,
        cand_sha40=cand_sha40,
        cand_tree_sha40=cand_tree_sha40,
        policy_manifest_sha256=policy_manifest_sha256,
    )
    root_pol_message = build_sovereign_binding_message(
        purpose=ROOT_POLICY_OVERRIDE_PURPOSE,
        repository_slug=repository_slug,
        base_sha40=base_sha40,
        cand_sha40=cand_sha40,
        cand_tree_sha40=cand_tree_sha40,
        policy_manifest_sha256=policy_manifest_sha256,
    )

    human_ratification: dict[str, Any] = {"verified": False}
    if ratification_sig_path is not None:
        if not ratification_sig_path.is_file():
            scanner_errors.append(f"ERR_MISSING_RATIFICATION_SIG_FILE:{ratification_sig_path.name}")
        else:
            sig_res = va.verify_openssh_detached_signature(
                message_bytes=pr_rat_message,
                signature_pem=ratification_sig_path.read_text(encoding="utf-8"),
                expected_namespace=pr_rat_ns,
                authorized_openssh_pubkeys=op_pubkeys,
                principal_name="operator_sovereign",
            )
            if sig_res.get("verified") is True:
                human_ratification = {
                    "verified": True,
                    "signer_role": "operator_sovereign",
                    "signature_fingerprint_sha256": sig_res["signature_fingerprint_sha256"],
                    "signed_manifest_sha256": sig_res["signed_payload_sha256"],
                }
            else:
                scanner_errors.append(str(sig_res.get("error", "ERR_RATIFICATION_SIG_INVALID")))

    root_policy_key_signed = False
    if root_policy_sig_path is not None:
        if not root_policy_sig_path.is_file():
            scanner_errors.append(f"ERR_MISSING_ROOT_POLICY_SIG_FILE:{root_policy_sig_path.name}")
        else:
            root_res = va.verify_openssh_detached_signature(
                message_bytes=root_pol_message,
                signature_pem=root_policy_sig_path.read_text(encoding="utf-8"),
                expected_namespace=root_pol_ns,
                authorized_openssh_pubkeys=root_pubkeys,
                principal_name="operator_sovereign",
            )
            if root_res.get("verified") is True:
                root_policy_key_signed = True
            else:
                scanner_errors.append(str(root_res.get("error", "ERR_ROOT_POLICY_SIG_INVALID")))

    # 5. Cryptographic Zone-2 DSSE v2 CI test & diff-coverage attestation verification
    actual_modified_exec_lines = compute_modified_executable_py_lines(
        repo_root, base_sha40, cand_sha40, changed_files
    )
    covered_executable_lines = 0
    executable_lines_modified = actual_modified_exec_lines

    test_attestation: dict[str, Any] = {"verified": False}
    if dsse_attestation_path is not None:
        if not dsse_attestation_path.is_file():
            scanner_errors.append(f"ERR_MISSING_DSSE_FILE:{dsse_attestation_path.name}")
        else:
            dsse_res = va.verify_dsse_ci_test_attestation(
                envelope_bytes=dsse_attestation_path.read_bytes(),
                expected_commit_sha40=cand_sha40,
                expected_tree_sha40=cand_tree_sha40,
                authorized_ci_pubkeys_hex=ci_pubkeys_hex,
                forbidden_operator_pubkeys_openssh=op_pubkeys,
                expected_repository=repository_slug,
                expected_base_sha40=base_sha40,
                expected_manifest_sha256=policy_manifest_sha256,
                expected_step_name=required_step_name,
                require_v2_claims=True,
                require_oidc_jwt=require_oidc,
                oidc_jwks=oidc_jwks,
            )
            if dsse_res.get("verified") is True:
                test_attestation = {
                    "verified": True,
                    "signer_zone": dsse_res["signer_zone"],
                    "git_commit_sha40": dsse_res["git_commit_sha40"],
                    "tree_sha40": dsse_res["tree_sha40"],
                    "exit_code": dsse_res["exit_code"],
                    "envelope_sha256": dsse_res["envelope_sha256"],
                }
                dc_att = dsse_res["diff_coverage"]
                if dc_att["executable_lines_modified"] < actual_modified_exec_lines:
                    scanner_errors.append(
                        f"ERR_DIFF_COVERAGE_DENOMINATOR_UNDERREPORTED:dsse={dc_att['executable_lines_modified']}<git_ast={actual_modified_exec_lines}"
                    )
                covered_executable_lines = int(dc_att["covered_executable_lines"])
                executable_lines_modified = int(dc_att["executable_lines_modified"])
            else:
                scanner_errors.append(str(dsse_res.get("error", "ERR_DSSE_INVALID")))

    # 6. Candidate-tree immutable blob hygiene (`audit-worktree --commit <cand_sha40>`)
    wt_rc, tree_rep = gk.audit_worktree_hygiene(repo_root, commit_ref=cand_sha40)
    hygiene_failed = bool(tree_rep.get("git_errors"))
    scanner_errors.extend(tree_rep.get("git_errors", []))
    for mv in tree_rep.get("mode_and_symlink_violations", []):
        scanner_errors.append(f"{mv.get('source')}:{mv.get('kind')}")
    for ev in tree_rep.get("encoding_violations", []):
        scanner_errors.append(f"{ev.get('source')}:{ev.get('kind')}")
    for bv in tree_rep.get("bom_manifest_violations", []):
        scanner_errors.append(f"{bv.get('source')}:{bv.get('kind')}")

    trojan_findings = [
        f"{item['source']}@{item['offset']}:{item['codepoint']}:{item['kind']}"
        for item in tree_rep.get("trojan_unicode_findings", [])
    ]
    self_containment_findings = [
        f"{item['source']}:{item['kind']}"
        for item in tree_rep.get("self_containment_violations", [])
    ]
    secrets_leaked = len(tree_rep.get("secret_findings", []))
    _ = wt_rc

    layer_violations: list[str] = []
    dynamic_import_violations: list[str] = []
    untrusted_sink_violations: list[str] = []
    ast_anchor_drifts: list[str] = []
    doc_derivation_drifts: list[str] = []
    workflow_security_findings: list[str] = []
    new_lockfile_vulnerabilities: list[str] = []
    config_spec_mismatches: list[str] = []

    expected_code_targets = 0
    analyzed_code_units = 0
    trivial_init_flags: list[bool] = []

    py_changed_any = False
    py_nondeleted_blobs: list[tuple[str, str, bytes]] = []
    pwsh_changed_any = False
    pwsh_nondeleted: list[tuple[str, str, bytes]] = []
    pwsh_deleted_locked: list[str] = []
    gha_changed_any = False
    gha_nondeleted: list[tuple[str, str, bytes]] = []
    lock_changed_any = False
    lock_nondeleted: list[tuple[str, str, bytes]] = []
    ffi_changed_nondeleted: list[tuple[str, str, bytes]] = []
    ffi_stub_deleted: list[str] = []
    standalone_ts_js_nondeleted: list[tuple[str, str, bytes]] = []
    standalone_rs_nondeleted: list[tuple[str, str, bytes]] = []
    openapi_changed: list[tuple[str, bytes]] = []
    openapi_deleted: list[str] = []
    schema_or_gov_json_changed: list[tuple[str, str, bytes]] = []
    schema_deleted: list[str] = []
    contracts_changed_any = False

    py_failed = False
    sinks_failed = False
    pwsh_failed = False
    gha_failed = False
    osv_failed = False
    contracts_failed = False
    bridge_failed = False

    for f in changed_files:
        canon, susp = gk.canonicalize_repo_path_ntfs(f)
        if susp or not canon:
            continue
        ext = pathlib.PurePosixPath(canon).suffix.lower()
        is_openapi_file = canon.rsplit("/", 1)[-1].startswith("openapi") and ext in {".yml", ".yaml", ".json"}
        is_schema_or_gov_json = canon.endswith(".schema.json") or (canon.startswith("protocol/") and ext == ".json")
        if ext == ".py":
            py_changed_any = True
        if ext in {".ps1", ".psm1", ".psd1"}:
            pwsh_changed_any = True
        if _is_gha_path(canon):
            gha_changed_any = True
        if _is_lock_or_manifest_canon(canon):
            lock_changed_any = True
        if (
            ext in {".rs", ".pyi", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".cts", ".mts"}
            or is_openapi_file
            or is_schema_or_gov_json
        ):
            contracts_changed_any = True

        raw_blob = _read_candidate_blob(repo_root, cand_sha40, f)
        if raw_blob is None:
            p_check_del = _git_bytes(repo_root, "ls-tree", cand_sha40, "--", f)
            if p_check_del.returncode == 0 and p_check_del.stdout == b"":
                if canon.startswith("protocol/") and ext in {".ps1", ".psm1", ".psd1"}:
                    pwsh_deleted_locked.append(f)
                if canon.endswith((".pyi", ".d.ts")):
                    ffi_stub_deleted.append(f)
                if is_openapi_file:
                    openapi_deleted.append(f)
                if canon.endswith(".schema.json"):
                    schema_deleted.append(f)
                continue
            scanner_errors.append(f"ERR_MISSING_CANDIDATE_BLOB:{f}")
            continue

        if ext in CODE_TARGET_EXTS:
            expected_code_targets += 1
            if canon.rsplit("/", 1)[-1] == "__init__.py" and _is_trivial_init_py(raw_blob):
                trivial_init_flags.append(True)
            else:
                trivial_init_flags.append(False)

        if ext == ".py":
            py_nondeleted_blobs.append((f, canon, raw_blob))
        elif ext in {".ps1", ".psm1", ".psd1"}:
            pwsh_nondeleted.append((f, canon, raw_blob))
        elif ext == ".rs":
            ffi_changed_nondeleted.append((f, canon, raw_blob))
            standalone_rs_nondeleted.append((f, canon, raw_blob))
        elif ext in {".ts", ".tsx", ".js", ".mjs", ".cjs", ".cts", ".mts"}:
            if canon.endswith(".d.ts"):
                ffi_changed_nondeleted.append((f, canon, raw_blob))
            standalone_ts_js_nondeleted.append((f, canon, raw_blob))

        if canon.endswith(".pyi"):
            ffi_changed_nondeleted.append((f, canon, raw_blob))
        if _is_gha_path(canon):
            gha_nondeleted.append((f, canon, raw_blob))
        if _is_lock_or_manifest_canon(canon):
            lock_nondeleted.append((f, canon, raw_blob))
        if canon.rsplit("/", 1)[-1].startswith("openapi") and ext in {".yml", ".yaml", ".json"}:
            openapi_changed.append((f, raw_blob))
        if canon.endswith(".schema.json") or (canon.startswith("protocol/") and ext == ".json"):
            schema_or_gov_json_changed.append((f, canon, raw_blob))

    # 7a. Python AST + Layer + Untrusted Sinks collectors
    for raw_f, canon_f, raw_b in py_nondeleted_blobs:
        try:
            src_txt = raw_b.decode("utf-8-sig")
            mod_name = canon_f[:-3].replace("/", ".")
            ast_res = gk.scan_python_ast_violations(
                src_txt,
                mod_name,
                forbidden_layer_prefixes=forbidden_python_layers,
                allow_dynamic_imports=(canon_f.startswith("protocol/")),
            )
            layer_violations.extend(ast_res["layer_violations"])
            dynamic_import_violations.extend(ast_res["dynamic_import_violations"])
            if not canon_f.startswith(("protocol/", "tests/")):
                untrusted_sink_violations.extend(scan_python_untrusted_sinks(src_txt, raw_f))
            analyzed_code_units += 1
        except Exception as exc:
            py_failed = True
            sinks_failed = True
            scanner_errors.append(f"ERR_PYTHON_AST_SCAN_FAILED:{raw_f}:{exc}")

    # 7b. PowerShell 7 AST + Base Lockfile Anchor collector (`A3` & `A4`)
    if pwsh_deleted_locked and not root_policy_key_signed:
        for del_ps in pwsh_deleted_locked:
            ast_anchor_drifts.append(f"PWSH_LOCKED_FILE_DELETED:{del_ps}")

    if pwsh_nondeleted:
        gate_ps1 = pwsh_gate_ps1 or (trusted_root / "protocol/Invoke-SmardPwshAstGate.ps1")
        pwsh_bin = shutil.which("pwsh") or shutil.which("pwsh.exe")
        if not gate_ps1.is_file():
            pwsh_failed = True
            scanner_errors.append("ERR_MISSING_PWSH_AST_GATE")
        elif pwsh_bin is None:
            pwsh_failed = True
            scanner_errors.append("ERR_PWSH_BINARY_UNAVAILABLE")
        else:
            with tempfile.TemporaryDirectory(prefix="smard_pwsh_cand_") as td:
                td_p = pathlib.Path(td)
                stage_root = td_p / "cand"
                stage_root.mkdir(parents=True, exist_ok=True)
                staged_entries: list[dict[str, str]] = []
                touches_locked_protocol_ps = any(c.startswith("protocol/") for _, c, _ in pwsh_nondeleted)

                # If protocol/*.ps1 changed, also stage unchanged protocol/*.ps1 from candidate so lockfile check is complete
                extra_proto_ps: list[tuple[str, bytes]] = []
                if touches_locked_protocol_ps:
                    for cand_p in _list_commit_paths(repo_root, cand_sha40):
                        if cand_p.startswith("protocol/") and cand_p.lower().endswith((".ps1", ".psm1", ".psd1")):
                            b_ps = _read_candidate_blob(repo_root, cand_sha40, cand_p)
                            if b_ps is not None:
                                extra_proto_ps.append((cand_p, b_ps))

                all_to_stage = {rel_p: blob_b for rel_p, _c, blob_b in pwsh_nondeleted}
                for rel_p, blob_b in extra_proto_ps:
                    all_to_stage.setdefault(rel_p, blob_b)

                for rel_ps, raw_ps in sorted(all_to_stage.items()):
                    out_p = stage_root / rel_ps
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    out_p.write_bytes(raw_ps)
                    staged_entries.append({
                        "stagedPath": str(out_p),
                        "logicalPath": rel_ps.replace("\\", "/"),
                    })

                target_json = td_p / "targets.json"
                target_json.write_text(json.dumps(staged_entries), encoding="utf-8")

                pwsh_env = {
                    **os.environ,
                    "XDG_CACHE_HOME": str(td_p / "xdg_cache"),
                    "XDG_CONFIG_HOME": str(td_p / "xdg_config"),
                    "XDG_DATA_HOME": str(td_p / "xdg_data"),
                }
                cmd_ps = [
                    pwsh_bin,
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-File",
                    str(gate_ps1),
                    "-SkipPSScriptAnalyzer",
                    "-TargetListJson",
                    str(target_json),
                    "-BaseDir",
                    str(stage_root),
                ]
                base_pwsh_lock = trusted_root / "protocol/pwsh-ast.lock.json"
                if touches_locked_protocol_ps and base_pwsh_lock.is_file() and not root_policy_key_signed:
                    cmd_ps.extend(["-LockfilePath", str(base_pwsh_lock), "-VerifyLockfile"])

                proc_ps = subprocess.run(
                    cmd_ps,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=pwsh_env,
                    timeout=60,
                    check=False,
                )
                try:
                    ps_out = json.loads(proc_ps.stdout) if proc_ps.stdout.strip() else None
                except json.JSONDecodeError:
                    ps_out = None

                if not isinstance(ps_out, dict):
                    pwsh_failed = True
                    scanner_errors.append(f"ERR_PWSH_AST_GATE_EXEC_FAILED:rc={proc_ps.returncode}:{proc_ps.stderr.strip()[:160]}")
                else:
                    analyzed_ps = set(ps_out.get("analyzedFiles", []))
                    for v_item in ps_out.get("violations", []):
                        if isinstance(v_item, dict):
                            ast_anchor_drifts.append(
                                f"pwsh:{v_item.get('file')}:{v_item.get('line')}:{v_item.get('ruleId')}"
                            )
                    if proc_ps.returncode != 0 and not ast_anchor_drifts:
                        pwsh_failed = True
                        scanner_errors.append(f"ERR_PWSH_AST_GATE_NONZERO_WITHOUT_FINDINGS:rc={proc_ps.returncode}")
                    changed_ps_rels = {r.replace("\\", "/") for r, _c, _b in pwsh_nondeleted}
                    if changed_ps_rels <= analyzed_ps:
                        analyzed_code_units += len(pwsh_nondeleted)
                    elif not ast_anchor_drifts:
                        pwsh_failed = True
                        scanner_errors.append("ERR_PWSH_AST_INCOMPLETE_TARGET_ANALYSIS")

    # 7c. GitHub Actions Workflows & Composite Actions collector (`A5`)
    if gha_changed_any and gha_nondeleted:
        try:
            gha_mod = _load_trusted_guard_module(trusted_root, "gha_workflow_guard")
            cand_blob_loader = lambda rel_p: _read_candidate_blob(repo_root, cand_sha40, rel_p)
            workflows_to_audit: dict[str, bytes] = {}
            actions_to_audit: dict[str, bytes] = {}
            any_action_changed = False

            for raw_f, canon_f, raw_b in gha_nondeleted:
                if canon_f.startswith(".github/workflows/"):
                    workflows_to_audit[raw_f] = raw_b
                else:
                    actions_to_audit[raw_f] = raw_b
                    any_action_changed = True

            # If a composite/local action changed, re-audit all workflows in candidate tree too
            if any_action_changed:
                for cand_p in _list_commit_paths(repo_root, cand_sha40):
                    if cand_p.startswith(".github/workflows/") and cand_p.lower().endswith((".yml", ".yaml")):
                        wb = _read_candidate_blob(repo_root, cand_sha40, cand_p)
                        if wb is not None:
                            workflows_to_audit.setdefault(cand_p, wb)

            for wf_rel, wf_bytes in sorted(workflows_to_audit.items()):
                wf_findings = gha_mod.audit_workflow_yaml_bytes(
                    wf_bytes,
                    source_name=wf_rel,
                    trusted_root=trusted_root,
                    blob_loader=cand_blob_loader,
                )
                workflow_security_findings.extend(wf_findings)
                if any(":incomplete-analysis:" in x for x in wf_findings):
                    gha_failed = True
                    scanner_errors.extend(x for x in wf_findings if ":incomplete-analysis:" in x)

            for act_rel, act_bytes in sorted(actions_to_audit.items()):
                act_findings = gha_mod.audit_action_yaml_bytes(
                    act_bytes,
                    source_name=act_rel,
                    trusted_root=trusted_root,
                    blob_loader=cand_blob_loader,
                )
                workflow_security_findings.extend(act_findings)
                if any(":incomplete-analysis:" in x for x in act_findings):
                    gha_failed = True
                    scanner_errors.extend(x for x in act_findings if ":incomplete-analysis:" in x)
        except Exception as exc:
            gha_failed = True
            scanner_errors.append(f"ERR_GHA_GUARD_FAILURE:{exc}")

    # 7d. Dependency Lockfiles & Manifests (`osv-scanner` + syntax) collector (`A6` / `C09`)
    if lock_changed_any and lock_nondeleted:
        try:
            cg_mod = _load_trusted_guard_module(trusted_root, "contract_guard")
            has_scannable = any(cg_mod.is_scannable_lockfile(pathlib.Path(c)) for _r, c, _b in lock_nondeleted)
            with tempfile.TemporaryDirectory(prefix="smard_osv_cand_") as td:
                stage_l = pathlib.Path(td)
                for raw_f, _canon_f, raw_b in lock_nondeleted:
                    dest = stage_l / raw_f
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(raw_b)
                osv_res = cg_mod.verify_lockfile_or_manifest(
                    stage_l,
                    osv_bin=osv_bin,
                    run_osv=has_scannable,
                    offline_or_no_resolve=True,
                )
            new_lockfile_vulnerabilities.extend(osv_res.get("cves_detected", []))
            for pe in osv_res.get("parse_errors", []):
                osv_failed = True
                scanner_errors.append(f"lockfile_parse:{pe}")
            for se in osv_res.get("scanner_errors", []):
                osv_failed = True
                scanner_errors.append(f"lockfile_osv:{se}")
            for bf in osv_res.get("bom_files", []):
                osv_failed = True
                scanner_errors.append(f"lockfile_bom:{bf}")
        except Exception as exc:
            osv_failed = True
            scanner_errors.append(f"ERR_LOCKFILE_COLLECTOR_FAILED:{exc}")

    # 7e. Contracts, FFI, OpenAPI, & Governed JSON Schemas collector (`A6` + `CR-01` + `CR-02`)
    contracts_applicable = bool(
        contracts_changed_any
        or ffi_changed_nondeleted
        or ffi_stub_deleted
        or openapi_changed
        or openapi_deleted
        or schema_or_gov_json_changed
        or schema_deleted
        or standalone_ts_js_nondeleted
        or standalone_rs_nondeleted
    )
    if openapi_deleted and not root_policy_key_signed:
        for del_oa in openapi_deleted:
            config_spec_mismatches.append(f"openapi_spec_deleted:{del_oa}")
    if schema_deleted and not root_policy_key_signed:
        for del_sc in schema_deleted:
            config_spec_mismatches.append(f"json_schema_deleted:{del_sc}")

    if schema_or_gov_json_changed:
        for raw_f, canon_f, raw_b in schema_or_gov_json_changed:
            try:
                parsed_j = gk.strict_loads_json_bytes(raw_b)
                if canon_f.endswith(".schema.json"):
                    jsonschema.Draft202012Validator.check_schema(parsed_j)
            except Exception as exc:
                config_spec_mismatches.append(f"json_schema_or_config_invalid:{raw_f}:{exc}")

    if openapi_changed:
        for raw_f, cand_oa in openapi_changed:
            base_oa = _read_candidate_blob(repo_root, base_sha40, raw_f)
            if base_oa is not None:
                resolved_oas = oasdiff_bin
                if resolved_oas is None:
                    env_oas = os.environ.get("SMARD_OASDIFF_BIN")
                    if env_oas and pathlib.Path(env_oas).is_file():
                        resolved_oas = pathlib.Path(env_oas)
                    else:
                        w_oas = shutil.which("oasdiff") or shutil.which("oasdiff.exe")
                        if w_oas:
                            resolved_oas = pathlib.Path(w_oas)
                if resolved_oas is None or not resolved_oas.is_file():
                    contracts_failed = True
                    scanner_errors.append(f"ERR_OASDIFF_BINARY_UNAVAILABLE:{raw_f}")
                else:
                    with tempfile.TemporaryDirectory(prefix="smard_oas_") as td:
                        b_file = pathlib.Path(td) / f"base_{pathlib.Path(raw_f).name}"
                        c_file = pathlib.Path(td) / f"cand_{pathlib.Path(raw_f).name}"
                        b_file.write_bytes(base_oa)
                        c_file.write_bytes(cand_oa)
                        proc_oa = subprocess.run(
                            [str(resolved_oas), "breaking", str(b_file), str(c_file), "--fail-on", "ERR"],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, check=False,
                        )
                        if proc_oa.returncode == 1 and not root_policy_key_signed:
                            config_spec_mismatches.append(f"openapi_breaking_change:{raw_f}")
                        elif proc_oa.returncode not in (0, 1):
                            contracts_failed = True
                            scanner_errors.append(f"ERR_OASDIFF_EXEC_FAILED:{raw_f}:rc={proc_oa.returncode}")

    # Partition changed `.rs` and `.ts/.js` files so FFI parity NEVER skips `tsc` or non-FFI `rustc` (`CR-01` & `CR-02`)
    def _rs_blob_has_ffi_attr(rb: bytes) -> bool:
        txt_r = rb.decode("utf-8-sig", errors="replace")
        return any(tok in txt_r for tok in ("#[pyfunction", "#[pyclass", "#[pymethods", "#[pyo3", "#[napi"))

    ffi_rs_nondeleted = [item for item in standalone_rs_nondeleted if _rs_blob_has_ffi_attr(item[2])]
    pure_rs_nondeleted = [item for item in standalone_rs_nondeleted if not _rs_blob_has_ffi_attr(item[2])]
    ffi_dts_nondeleted = [item for item in standalone_ts_js_nondeleted if item[1].endswith(".d.ts")]
    exec_ts_js_nondeleted = [item for item in standalone_ts_js_nondeleted if not item[1].endswith(".d.ts")]

    need_cand_scan = bool(
        ffi_changed_nondeleted or ffi_stub_deleted or ffi_rs_nondeleted or exec_ts_js_nondeleted
    )
    cand_paths = _list_commit_paths(repo_root, cand_sha40) if need_cand_scan else []
    has_ffi_in_cand = any(p.lower().endswith((".pyi", ".d.ts")) for p in cand_paths)
    if not has_ffi_in_cand and (ffi_stub_deleted or ffi_rs_nondeleted):
        for cp in cand_paths:
            if cp.lower().endswith(".rs"):
                rb_c = _read_candidate_blob(repo_root, cand_sha40, cp)
                if rb_c is not None and _rs_blob_has_ffi_attr(rb_c):
                    has_ffi_in_cand = True
                    break

    if has_ffi_in_cand and (ffi_changed_nondeleted or ffi_stub_deleted or ffi_rs_nondeleted):
        try:
            cg_mod = _load_trusted_guard_module(trusted_root, "contract_guard")
            with tempfile.TemporaryDirectory(prefix="smard_ffi_cand_") as td:
                stage_f = pathlib.Path(td)
                for cp in cand_paths:
                    if cp.lower().endswith((".rs", ".pyi", ".d.ts", ".py", ".ts", ".tsx", ".json", ".toml", ".lock")):
                        cb = _read_candidate_blob(repo_root, cand_sha40, cp)
                        if cb is not None:
                            out_cp = stage_f / cp
                            out_cp.parent.mkdir(parents=True, exist_ok=True)
                            out_cp.write_bytes(cb)
                ffi_res = cg_mod.verify_ffi_contract_guard(stage_f)
            if ffi_res["returncode"] == 2:
                contracts_failed = True
                for fl in ffi_res.get("failures", []):
                    scanner_errors.append(f"ffi_infra:{fl}")
            elif ffi_res["returncode"] != 0:
                for fl in ffi_res.get("failures", []):
                    config_spec_mismatches.append(f"ffi_contract:{fl}")
            else:
                analyzed_code_units += len(ffi_rs_nondeleted) + len(ffi_dts_nondeleted)
        except Exception as exc:
            contracts_failed = True
            scanner_errors.append(f"ERR_FFI_COLLECTOR_FAILED:{exc}")
    elif ffi_stub_deleted and not root_policy_key_signed:
        for del_st in ffi_stub_deleted:
            config_spec_mismatches.append(f"ffi_stub_deleted:{del_st}")

    # Pure non-FFI `.rs` files ALWAYS require real `rustc` compilation
    if pure_rs_nondeleted:
        rustc_exe = shutil.which("rustc.exe" if sys.platform == "win32" else "rustc") or shutil.which("rustc")
        if not rustc_exe:
            contracts_failed = True
            scanner_errors.append("ERR_RUSTC_UNAVAILABLE_FOR_CHANGED_RS_TARGETS")
        else:
            with tempfile.TemporaryDirectory(prefix="smard_rs_cand_") as td:
                td_r = pathlib.Path(td)
                ok_all_rs = True
                for idx_r, (rf, _cf, rb) in enumerate(pure_rs_nondeleted):
                    rs_p = td_r / f"u_{idx_r}.rs"
                    rs_p.write_bytes(rb)
                    pr_r = subprocess.run(
                        [rustc_exe, "--edition", "2021", "--crate-type", "lib", "--emit=metadata", str(rs_p), "--out-dir", str(td_r)],
                        capture_output=True, text=True, timeout=30, check=False,
                    )
                    if pr_r.returncode != 0:
                        ok_all_rs = False
                        config_spec_mismatches.append(f"rust_compile_failed:{rf}")
                if ok_all_rs:
                    analyzed_code_units += len(pure_rs_nondeleted)

    # Executable `.ts/.tsx/.js/.mjs/.cjs/.cts/.mts` files ALWAYS require real `tsc` validation (even in PyO3/NAPI repos!)
    if exec_ts_js_nondeleted:
        tsc_exe = shutil.which("tsc.cmd" if sys.platform == "win32" else "tsc") or shutil.which("tsc")
        if not tsc_exe:
            contracts_failed = True
            scanner_errors.append("ERR_TSC_UNAVAILABLE_FOR_CHANGED_TS_JS_TARGETS")
        else:
            with tempfile.TemporaryDirectory(prefix="smard_ts_cand_") as td:
                td_t = pathlib.Path(td)
                # Stage ambient `.d.ts` files from candidate tree alongside changed TS/JS targets
                dts_staged: list[str] = []
                for cp in cand_paths:
                    if cp.lower().endswith(".d.ts"):
                        cb_d = _read_candidate_blob(repo_root, cand_sha40, cp)
                        if cb_d is not None:
                            dp = td_t / cp
                            dp.parent.mkdir(parents=True, exist_ok=True)
                            dp.write_bytes(cb_d)
                            dts_staged.append(str(dp))
                ts_files: list[str] = list(dts_staged)
                for rf, _cf, rb in exec_ts_js_nondeleted:
                    tp = td_t / rf
                    tp.parent.mkdir(parents=True, exist_ok=True)
                    tp.write_bytes(rb)
                    ts_files.append(str(tp))
                pr_t = subprocess.run(
                    [tsc_exe, "--noEmit", "--allowJs", "--checkJs", "--strict", "--pretty", "false", *ts_files],
                    capture_output=True, text=True, timeout=30, check=False,
                )
                if pr_t.returncode != 0:
                    config_spec_mismatches.append("tsc_typecheck_failed")
                else:
                    analyzed_code_units += len(exec_ts_js_nondeleted)

    # 7f. Documentary Derivation Bridge collector
    all_cand_paths_for_bridge = _list_commit_paths(repo_root, cand_sha40)
    req_doc_paths = [p for p in all_cand_paths_for_bridge if p.lower().startswith("docs/requirements/") and p.lower().endswith(".md")]
    req_spec_map: dict[str, int] = {}
    req_hdr_re = re.compile(r"(?m)^#+\s*(?P<id>REQ-[A-Za-z0-9_.-]+?)(?:\+(?P<ver>[0-9]+))?\b")
    for rdp in req_doc_paths:
        rb = _read_candidate_blob(repo_root, cand_sha40, rdp)
        if rb is not None:
            rtxt = rb.decode("utf-8-sig", errors="replace")
            for m_rq in req_hdr_re.finditer(rtxt):
                req_spec_map[m_rq.group("id")] = int(m_rq.group("ver") or "1")

    bridge_applicable = len(req_spec_map) > 0
    if bridge_applicable:
        try:
            surf_files: dict[str, str] = {}
            for cp in all_cand_paths_for_bridge:
                ext_c = pathlib.PurePosixPath(cp).suffix.lower()
                if ext_c in {".py", ".ts", ".tsx", ".rs", ".ps1", ".psm1", ".psd1", ".yml", ".yaml"}:
                    cb = _read_candidate_blob(repo_root, cand_sha40, cp)
                    if cb is not None:
                        surf_files[cp] = cb.decode("utf-8-sig", errors="replace")
            b_rc, b_rep = gk.verify_bridge_coverage(req_spec_map, surf_files)
            if b_rc != 0:
                for u_r in b_rep.get("uncovered_requirements", []):
                    doc_derivation_drifts.append(f"uncovered_impl:{u_r}")
                for ut_r in b_rep.get("untested_requirements", []):
                    doc_derivation_drifts.append(f"untested_verify:{ut_r}")
                for st_t in b_rep.get("stale_revision_tags", []):
                    doc_derivation_drifts.append(f"stale_tag:{st_t.get('path')}:{st_t.get('req_id')}")
                for se_b in b_rep.get("surface_errors", []):
                    doc_derivation_drifts.append(se_b)
                doc_derivation_drifts.extend(b_rep.get("doc_derivation_drifts", []))
        except Exception as exc:
            bridge_failed = True
            scanner_errors.append(f"ERR_BRIDGE_COLLECTOR_FAILED:{exc}")

    # Optional `gitleaks` supplement on changed blobs when available
    gitleaks_bin = os.environ.get("SMARD_GITLEAKS_BIN") or shutil.which("gitleaks") or shutil.which("gitleaks.exe")
    if gitleaks_bin and pathlib.Path(gitleaks_bin).is_file():
        with tempfile.TemporaryDirectory(prefix="smard_gl_") as td:
            gl_stage = pathlib.Path(td) / "files"
            gl_rep = pathlib.Path(td) / "gl.json"
            gl_stage.mkdir(parents=True, exist_ok=True)
            wrote_any = False
            for f in changed_files:
                b_f = _read_candidate_blob(repo_root, cand_sha40, f)
                if b_f is not None:
                    fp = gl_stage / f
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_bytes(b_f)
                    wrote_any = True
            if wrote_any:
                proc_gl = subprocess.run(
                    [str(gitleaks_bin), "detect", "--no-git", "--source", str(gl_stage), "--report-format", "json", "--report-path", str(gl_rep)],
                    capture_output=True, text=True, timeout=30, check=False,
                )
                if proc_gl.returncode == 1 and gl_rep.is_file():
                    try:
                        gl_items = json.loads(gl_rep.read_text(encoding="utf-8"))
                        if isinstance(gl_items, list):
                            secrets_leaked = max(secrets_leaked, len(gl_items))
                    except Exception:
                        pass

    all_trivial_init = bool(trivial_init_flags) and all(trivial_init_flags)
    unowned_files = sorted(set(_check_codeowners_coverage(trusted_root, changed_files)))
    layer_violations = sorted(set(layer_violations))
    dynamic_import_violations = sorted(set(dynamic_import_violations))
    untrusted_sink_violations = sorted(set(untrusted_sink_violations))
    ast_anchor_drifts = sorted(set(ast_anchor_drifts))
    doc_derivation_drifts = sorted(set(doc_derivation_drifts))
    workflow_security_findings = sorted(set(workflow_security_findings))
    new_lockfile_vulnerabilities = sorted(set(new_lockfile_vulnerabilities))
    self_containment_findings = sorted(set(self_containment_findings))
    trojan_findings = sorted(set(trojan_findings))
    config_spec_mismatches = sorted(set(config_spec_mismatches))

    surface_collectors = {
        "python_ast_and_layers": _make_collector_status(
            applicable=py_changed_any,
            failed=py_failed,
            finding_count=len(layer_violations) + len(dynamic_import_violations),
            clean_reason="python_ast_and_layer_scan_passed" if py_nondeleted_blobs else "changed_python_files_deleted_in_candidate",
            finding_reason="python_layer_or_dynamic_import_violations_detected",
        ),
        "untrusted_sinks": _make_collector_status(
            applicable=len(py_nondeleted_blobs) > 0,
            failed=sinks_failed,
            finding_count=len(untrusted_sink_violations),
            clean_reason="python_untrusted_sink_scan_passed",
            finding_reason="untrusted_sink_violations_detected",
        ),
        "powershell_ast_and_lock": _make_collector_status(
            applicable=pwsh_changed_any,
            failed=pwsh_failed,
            finding_count=len(ast_anchor_drifts),
            clean_reason="pwsh_ast_gate_and_lock_verified" if pwsh_nondeleted else "deleted_pwsh_files_checked",
            finding_reason="pwsh_ast_security_or_lock_drift_detected",
        ),
        "gha_workflows_and_actions": _make_collector_status(
            applicable=gha_changed_any,
            failed=gha_failed,
            finding_count=len(workflow_security_findings),
            clean_reason="gha_workflow_and_action_guard_passed" if gha_nondeleted else "deleted_gha_files_checked",
            finding_reason="gha_workflow_security_findings_detected",
        ),
        "dependency_lockfiles_osv": _make_collector_status(
            applicable=lock_changed_any,
            failed=osv_failed,
            finding_count=len(new_lockfile_vulnerabilities),
            clean_reason="manifest_syntax_and_osv_passed" if lock_nondeleted else "deleted_lockfiles_checked",
            finding_reason="lockfile_vulnerabilities_detected",
        ),
        "contracts_openapi_ffi_schemas": _make_collector_status(
            applicable=contracts_applicable,
            failed=contracts_failed,
            finding_count=len(config_spec_mismatches),
            clean_reason="contracts_schemas_and_compilers_passed",
            finding_reason="contract_or_schema_mismatches_detected",
        ),
        "doc_derivation_bridge": _make_collector_status(
            applicable=bridge_applicable,
            failed=bridge_failed,
            finding_count=len(doc_derivation_drifts),
            clean_reason="bidirectional_requirement_bridge_verified",
            finding_reason="doc_derivation_drifts_detected",
            na_reason="no_governed_requirement_specs_in_candidate_tree",
        ),
        "codeowners_governance": _make_collector_status(
            applicable=True,
            failed=False,
            finding_count=len(unowned_files),
            clean_reason="trusted_codeowners_verified",
            finding_reason="unowned_changed_files_detected",
        ),
        "worktree_self_containment": _make_collector_status(
            applicable=True,
            failed=hygiene_failed,
            finding_count=len(self_containment_findings),
            clean_reason="candidate_blobs_self_contained",
            finding_reason="external_or_desktop_paths_detected",
        ),
        "trojan_unicode": _make_collector_status(
            applicable=True,
            failed=hygiene_failed,
            finding_count=len(trojan_findings),
            clean_reason="candidate_blobs_free_of_trojan_unicode",
            finding_reason="trojan_unicode_detected",
        ),
        "secrets_hygiene": _make_collector_status(
            applicable=True,
            failed=hygiene_failed,
            finding_count=secrets_leaked,
            clean_reason="candidate_blobs_free_of_secrets",
            finding_reason="secret_leak_detected",
        ),
    }

    return {
        "bundle_provenance": {
            "repository": repository_slug,
            "base_commit_sha40": base_sha40,
            "candidate_commit_sha40": cand_sha40,
            "candidate_tree_sha40": cand_tree_sha40,
            "policy_manifest_sha256": policy_manifest_sha256,
            "trusted_verifier_origin": trusted_verifier_origin,
            "builder_identity": builder_identity,
        },
        "surface_collectors": surface_collectors,
        "requires_ratification": bool(effective_requires_ratification),
        "human_ratification": human_ratification,
        "changed_files": changed_files,
        "scanner_telemetry": {
            "enumerated_files": int(tree_rep["enumerated_files"]),
            "analyzed_files": int(tree_rep["analyzed_files"]),
            "expected_code_targets": expected_code_targets,
            "analyzed_code_units": analyzed_code_units,
            "all_changed_code_files_trivial_init": all_trivial_init,
        },
        "scanner_errors": sorted(set(scanner_errors)),
        "root_policy_key_signed": root_policy_key_signed,
        "candidate_tree_commit_sha40": cand_sha40,
        "test_attestation": test_attestation,
        "diff_coverage": {
            "covered_executable_lines": int(covered_executable_lines),
            "executable_lines_modified": int(executable_lines_modified),
        },
        "policy_thresholds": {
            "min_diff_coverage_bps": min_bps,
        },
        "layer_violations": layer_violations,
        "dynamic_import_violations": dynamic_import_violations,
        "ast_anchor_drifts": ast_anchor_drifts,
        "doc_derivation_drifts": doc_derivation_drifts,
        "workflow_security_findings": workflow_security_findings,
        "new_lockfile_vulnerabilities": new_lockfile_vulnerabilities,
        "unowned_files": unowned_files,
        "self_containment_violations": self_containment_findings,
        "trojan_unicode_findings": trojan_findings,
        "config_spec_mismatches": config_spec_mismatches,
        "untrusted_sink_violations": untrusted_sink_violations,
        "secrets_leaked": int(secrets_leaked),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build authenticated PR evidence bundle strictly from verified Git & Zone-2/Zone-3 cryptographic artifacts"
    )
    parser.add_argument("--repo", type=pathlib.Path, required=True)
    parser.add_argument("--trusted-root", type=pathlib.Path, default=PROTOCOL_DIR.parent)
    parser.add_argument("--repository-slug", type=str, required=True)
    parser.add_argument("--base-ref", type=str, required=True)
    parser.add_argument("--candidate-ref", type=str, required=True)
    parser.add_argument("--dsse-attestation", type=pathlib.Path, default=None)
    parser.add_argument("--ratification-sig", type=pathlib.Path, default=None)
    parser.add_argument("--root-policy-sig", type=pathlib.Path, default=None)
    parser.add_argument("--out", type=pathlib.Path, required=True)

    args = parser.parse_args(argv)
    bundle = assemble_authenticated_pr_bundle(
        repo_root=args.repo.resolve(),
        trusted_root=args.trusted_root.resolve(),
        repository_slug=args.repository_slug,
        base_ref=args.base_ref,
        candidate_ref=args.candidate_ref,
        dsse_attestation_path=args.dsse_attestation,
        ratification_sig_path=args.ratification_sig,
        root_policy_sig_path=args.root_policy_sig,
    )
    args.out.write_text(json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
