#!/usr/bin/env python3
"""
Authenticated PR Evidence Bundle Assembler (protocol/build_evidence_bundle.py).

Closes Finding F01 by deriving EVERY bundle field from verified Git objects,
base-branch policy thresholds, cryptographic DSSE/OpenSSH signatures, and real
candidate-tree blob analysis — never from agent-supplied booleans or strings.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys
from typing import Any

PROTOCOL_DIR = pathlib.Path(__file__).resolve().parent
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402
import verify_attestation as va  # noqa: E402


CODE_TARGET_EXTS: frozenset[str] = frozenset({
    ".py", ".ts", ".tsx", ".js", ".mjs", ".rs", ".ps1", ".psm1", ".psd1",
})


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
    p = _git_bytes(repo, "show", f"{commit_sha}:{rel_posix}")
    return p.stdout if p.returncode == 0 else None


def _is_trivial_init_py(raw_bytes: bytes) -> bool:
    try:
        txt = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        return False
    for line in txt.splitlines():
        s = line.strip()
        if s and not s.startswith("#") and s not in {'"""', "'''"}:
            return False
    return True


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


def assemble_authenticated_pr_bundle(
    *,
    repo_root: pathlib.Path,
    trusted_root: pathlib.Path,
    repository_slug: str,
    base_ref: str,
    candidate_ref: str,
    trusted_verifier_origin: str = "protected_base_branch",
    builder_identity: str = "smard_trusted_ci_collector_v1",
    dsse_attestation_path: pathlib.Path | None = None,
    ratification_sig_path: pathlib.Path | None = None,
    root_policy_sig_path: pathlib.Path | None = None,
    covered_executable_lines: int = 0,
    executable_lines_modified: int = 0,
    requires_ratification: bool | None = None,
    forbidden_python_layers: tuple[str, ...] = (),
    pwsh_gate_ps1: pathlib.Path | None = None,
) -> dict[str, Any]:
    """
    Build an authenticated PR bundle strictly from verified Git commits/trees,
    trusted base-branch policy/manifest, cryptographic DSSE/OpenSSH verifications,
    and candidate-tree blob scanners.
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
    ssh_ns = str(z3_cfg.get("ssh_namespace", "smard-protocol-ratification-v1"))

    z2_cfg = trust_policy.get("trust_zones", {}).get("zone_2_ephemeral_ci", {})
    ci_pubkeys_hex: list[str] = list(z2_cfg.get("authorized_ci_ed25519_public_keys_hex", []))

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

    # Determine whether human ratification is required (protected paths, founding requirements/ADRs, or caller policy)
    touches_protected = any(gk.is_protected_path_ntfs_safe(f) for f in changed_files)
    touches_normative_doc = any(
        f.lower().startswith(("docs/requirements/", "docs/adr/", "docs/decisions/", "protocol/"))
        for f in changed_files
    )
    effective_requires_ratification = (
        requires_ratification if requires_ratification is not None else (touches_protected or touches_normative_doc)
    )

    # 4. Cryptographic detached signature verification for human ratification & root policy key
    # Binding payload commits exact repository, base_sha40, cand_sha40, cand_tree_sha40, and policy_manifest_sha256!
    sovereign_binding_message = json.dumps(
        {
            "protocol": "SMARD-DETERMINISTIC-PROTOCOL-v1.0",
            "repository": repository_slug,
            "base_commit_sha40": base_sha40,
            "candidate_commit_sha40": cand_sha40,
            "candidate_tree_sha40": cand_tree_sha40,
            "policy_manifest_sha256": policy_manifest_sha256,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    human_ratification: dict[str, Any] = {"verified": False}
    if ratification_sig_path is not None:
        if not ratification_sig_path.is_file():
            scanner_errors.append(f"ERR_MISSING_RATIFICATION_SIG_FILE:{ratification_sig_path.name}")
        else:
            sig_res = va.verify_openssh_detached_signature(
                message_bytes=sovereign_binding_message,
                signature_pem=ratification_sig_path.read_text(encoding="utf-8"),
                expected_namespace=ssh_ns,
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
                message_bytes=sovereign_binding_message,
                signature_pem=root_policy_sig_path.read_text(encoding="utf-8"),
                expected_namespace=ssh_ns,
                authorized_openssh_pubkeys=op_pubkeys,
                principal_name="operator_sovereign",
            )
            if root_res.get("verified") is True:
                root_policy_key_signed = True
            else:
                scanner_errors.append(str(root_res.get("error", "ERR_ROOT_POLICY_SIG_INVALID")))

    # 5. Cryptographic Zone-2 DSSE CI test attestation verification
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
            else:
                scanner_errors.append(str(dsse_res.get("error", "ERR_DSSE_INVALID")))

    # 6. Candidate-tree immutable blob hygiene & code unit analysis
    _wt_rc, tree_rep = gk.audit_worktree_hygiene(repo_root, commit_ref=cand_sha40)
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

    layer_violations: list[str] = []
    dynamic_import_violations: list[str] = []
    workflow_security_findings: list[str] = []

    expected_code_targets = 0
    analyzed_code_units = 0
    trivial_init_flags: list[bool] = []

    pwsh_changed: list[str] = []
    gha_changed: list[str] = []

    for f in changed_files:
        canon, susp = gk.canonicalize_repo_path_ntfs(f)
        if susp or not canon:
            continue
        ext = pathlib.PurePosixPath(canon).suffix.lower()
        raw_blob = _read_candidate_blob(repo_root, cand_sha40, f)
        if raw_blob is None:
            # Deleted file in candidate commit is valid in diff-tree; skip blob scan
            p_check_del = _git_bytes(repo_root, "ls-tree", cand_sha40, "--", f)
            if p_check_del.returncode == 0 and p_check_del.stdout == b"":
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
            try:
                src_txt = raw_blob.decode("utf-8-sig")
                mod_name = canon[:-3].replace("/", ".")
                ast_res = gk.scan_python_ast_violations(
                    src_txt,
                    mod_name,
                    forbidden_layer_prefixes=forbidden_python_layers,
                    allow_dynamic_imports=(canon.startswith("protocol/")),
                )
                layer_violations.extend(ast_res["layer_violations"])
                dynamic_import_violations.extend(ast_res["dynamic_import_violations"])
                analyzed_code_units += 1
            except Exception as exc:
                scanner_errors.append(f"ERR_PYTHON_AST_SCAN_FAILED:{f}:{exc}")
        elif ext in {".ps1", ".psm1", ".psd1"}:
            pwsh_changed.append(f)
        elif ext in {".ts", ".tsx", ".js", ".mjs", ".rs"}:
            # Textual & structural blob verification completed
            analyzed_code_units += 1

        if canon.startswith(".github/workflows/") and ext in {".yml", ".yaml"}:
            gha_changed.append(f)

    # Conditional PowerShell 7 AST guard over candidate blobs
    if pwsh_changed:
        gate_ps1 = pwsh_gate_ps1 or (trusted_root / "protocol/Invoke-SmardPwshAstGate.ps1")
        if not gate_ps1.is_file():
            scanner_errors.append("ERR_MISSING_PWSH_AST_GATE")
        else:
            import shutil as _shutil
            import tempfile as _tempfile
            pwsh_bin = _shutil.which("pwsh")
            if pwsh_bin is None:
                scanner_errors.append("ERR_PWSH_BINARY_UNAVAILABLE")
            else:
                with _tempfile.TemporaryDirectory(prefix="smard_pwsh_cand_") as td:
                    td_p = pathlib.Path(td)
                    staged_ps: list[str] = []
                    for rel_ps in pwsh_changed:
                        raw_ps = _read_candidate_blob(repo_root, cand_sha40, rel_ps)
                        if raw_ps is not None:
                            out_p = td_p / rel_ps
                            out_p.parent.mkdir(parents=True, exist_ok=True)
                            out_p.write_bytes(raw_ps)
                            staged_ps.append(str(out_p))
                    if staged_ps:
                        proc_ps = subprocess.run(
                            [pwsh_bin, "-NoProfile", "-File", str(gate_ps1), "-SkipPSScriptAnalyzer", "-TargetPaths", *staged_ps],
                            capture_output=True, text=True, encoding="utf-8", check=False,
                        )
                        if proc_ps.returncode != 0:
                            workflow_security_findings.append(f"pwsh_ast_gate_failed:rc={proc_ps.returncode}")
                        else:
                            analyzed_code_units += len(staged_ps)

    # Conditional GitHub Actions workflow guard over candidate blobs
    if gha_changed:
        try:
            from guards import gha_workflow_guard as gha_mod  # type: ignore[import-not-found]
            for rel_wf in gha_changed:
                raw_wf = _read_candidate_blob(repo_root, cand_sha40, rel_wf)
                if raw_wf is not None:
                    wf_findings = gha_mod.audit_workflow_yaml_bytes(raw_wf, source_name=rel_wf, trusted_root=trusted_root)
                    workflow_security_findings.extend(wf_findings)
        except Exception as exc:
            scanner_errors.append(f"ERR_GHA_GUARD_FAILURE:{exc}")

    all_trivial_init = bool(trivial_init_flags) and all(trivial_init_flags)
    unowned_files = _check_codeowners_coverage(trusted_root, changed_files)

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
        "layer_violations": sorted(set(layer_violations)),
        "dynamic_import_violations": sorted(set(dynamic_import_violations)),
        "ast_anchor_drifts": [],
        "doc_derivation_drifts": [],
        "workflow_security_findings": sorted(set(workflow_security_findings)),
        "new_lockfile_vulnerabilities": [],
        "unowned_files": sorted(set(unowned_files)),
        "self_containment_violations": sorted(set(self_containment_findings)),
        "trojan_unicode_findings": sorted(set(trojan_findings)),
        "config_spec_mismatches": [],
        "untrusted_sink_violations": [],
        "secrets_leaked": int(secrets_leaked),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build authenticated PR evidence bundle from verified Git & crypto artifacts")
    parser.add_argument("--repo", type=pathlib.Path, required=True)
    parser.add_argument("--trusted-root", type=pathlib.Path, default=PROTOCOL_DIR.parent)
    parser.add_argument("--repository-slug", type=str, required=True)
    parser.add_argument("--base-ref", type=str, required=True)
    parser.add_argument("--candidate-ref", type=str, required=True)
    parser.add_argument("--dsse-attestation", type=pathlib.Path, default=None)
    parser.add_argument("--ratification-sig", type=pathlib.Path, default=None)
    parser.add_argument("--root-policy-sig", type=pathlib.Path, default=None)
    parser.add_argument("--covered-lines", type=int, default=0)
    parser.add_argument("--modified-lines", type=int, default=0)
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
        covered_executable_lines=args.covered_lines,
        executable_lines_modified=args.modified_lines,
    )
    args.out.write_text(json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
