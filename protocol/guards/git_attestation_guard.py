"""
Multi-Parent Git SSH Ed25519 Attestation & NTFS Path Governance Guard (protocol/guards/git_attestation_guard.py).

Fixes all C07 & Leader-1 adversarial findings:
1. Covers `*.cedar`, `*.cedarschema`, `.gitattributes`, `**/.gitattributes`, `.gitmodules`, `**/.gitmodules`,
   `capabilities.hermetic.json`, `**/capabilities.hermetic.json`, `CODEOWNERS` (plus exact Linux casing
   check on `.github/CODEOWNERS` / `docs/CODEOWNERS`), `protocol/**`, `.github/workflows/**`,
   `REQUIREMENT-ZERO.MD`, and `PREFLIGHT-ADR.md`.
2. Sovereign governance floor is non-disableable.
3. Unifies NTFS `$UpCase` (Greek `Σ/ς -> σ`, Turkish `İ -> i`), BiDi, and homoglyph canonicalization
   across path rules AND multi-parent lookup helpers.
4. Cross-checks leaf entries (`100644`, `120000`, `160000`) against directory prefixes in every commit
   tree (`src/linkdir` vs `src/LINKDIR/payload.py`, CVE-2021-21300 / CVE-2024-32002 class), inspects
   raw unstripped symlink blobs, blocks symlinks targeting subtrees containing protected files, and
   blocks orphan/unsafe `160000` gitlinks.
5. Eliminates the `len(sig_raw) == 64` zero-byte DSSE bypass by delegating directly to
   `verify_attestation.verify_dsse_ci_test_attestation` (pure `cryptography` Ed25519 verification).
"""
from __future__ import annotations

import fnmatch
import pathlib
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Any

PROTOCOL_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402
import verify_attestation as va  # noqa: E402

SOVEREIGN_PROTECTED_PATTERNS: tuple[str, ...] = (
    "protocol/**",
    "policy/**",
    "policies/**",
    ".github/workflows/**",
    ".github/actions/**",
    ".github/dependabot.yml",
    ".github/dependabot.yaml",
    "refs/gittuf/**",
    "codeowners",
    ".github/codeowners",
    "docs/codeowners",
    ".gitlab/codeowners",
    ".gitea/codeowners",
    ".gitattributes",
    "**/.gitattributes",
    ".gitmodules",
    "**/.gitmodules",
    "capabilities.hermetic.json",
    "**/capabilities.hermetic.json",
    "capabilities_hermetic.json",
    "**/capabilities_hermetic.json",
    ".importlinter",
    "deny.toml",
    ".dependency-cruiser.*",
    "**/.dependency-cruiser.*",
    "rules.md",
    "methodology.md",
    "agents.md",
    "requirement-zero.md",
    "**/requirement-zero.md",
    "preflight-adr.md",
    "**/preflight-adr.md",
    "*.rego",
    "**/*.rego",
    "*.cedar",
    "**/*.cedar",
    "*.cedarschema",
    "**/*.cedarschema",
)

EXACT_LINUX_CODEOWNERS_CASING: dict[str, str] = {
    "codeowners": "CODEOWNERS",
    ".github/codeowners": ".github/CODEOWNERS",
    "docs/codeowners": "docs/CODEOWNERS",
}


@dataclass(frozen=True)
class PathRule:
    name: str
    pattern: str
    allowed_principals: frozenset[str]


@dataclass(frozen=True)
class GuardPolicy:
    sovereign_principals: frozenset[str] = frozenset({"operator_sovereign", "maintainer"})
    delegated_rules: tuple[PathRule, ...] = (
        PathRule("allow-src", "src/**", frozenset({"operator_sovereign", "maintainer", "agent-dev"})),
        PathRule("allow-tests", "tests/**", frozenset({"operator_sovereign", "maintainer", "agent-dev"})),
        PathRule("allow-docs", "docs/**", frozenset({"operator_sovereign", "maintainer", "agent-dev"})),
    )


@dataclass
class GuardAuditResult:
    allowed: bool
    exit_code: int
    checked_commits: list[str] = field(default_factory=list)
    violations: list[str] = field(default_factory=list)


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


def canonicalize_git_path(raw_path: str) -> tuple[str, list[str]]:
    """Canonicalize Git path using exact Gatekeeper NTFS/Unicode rules + Linux casing checks."""
    issues: list[str] = []
    canon, susp = gk.canonicalize_repo_path_ntfs(raw_path)
    if susp or not canon:
        issues.append(f"ERR_SUSPICIOUS_OR_INVALID_GIT_PATH:{raw_path}")
        return canon, issues

    norm_raw = raw_path.replace("\\", "/")
    if canon.startswith(".github/workflows/") and not norm_raw.startswith(".github/workflows/"):
        issues.append(f"ERR_NON_CANONICAL_GITHUB_WORKFLOWS_CASING:{raw_path}")
    if canon.startswith(".github/actions/") and not norm_raw.startswith(".github/actions/"):
        issues.append(f"ERR_NON_CANONICAL_GITHUB_ACTIONS_CASING:{raw_path}")
    if canon in EXACT_LINUX_CODEOWNERS_CASING and norm_raw != EXACT_LINUX_CODEOWNERS_CASING[canon]:
        issues.append(f"ERR_NON_CANONICAL_CODEOWNERS_CASING:{raw_path}")

    return canon, issues


def _matches_glob(canon_path: str, pattern: str) -> bool:
    norm_pat = "/".join(gk._fold_unicode_rego_compatible(s) for s in pattern.replace("\\", "/").split("/") if s)
    if norm_pat.startswith("**/"):
        tail = norm_pat[3:]
        if fnmatch.fnmatchcase(canon_path, tail) or fnmatch.fnmatchcase(canon_path.rsplit("/", 1)[-1], tail):
            return True
    if norm_pat.endswith("/**"):
        pref = norm_pat[:-3]
        return canon_path == pref or canon_path.startswith(pref + "/")
    return fnmatch.fnmatchcase(canon_path, norm_pat)


def is_sovereign_governance_path(canon_path: str) -> bool:
    if gk.is_protected_path_ntfs_safe(canon_path):
        return True
    return any(_matches_glob(canon_path, pat) for pat in SOVEREIGN_PROTECTED_PATTERNS)


def authorize_path_for_principal(raw_path: str, principal: str, policy: GuardPolicy) -> tuple[bool, list[str]]:
    canon, issues = canonicalize_git_path(raw_path)
    if issues:
        return False, issues

    # Non-disableable sovereign governance floor (deny-wins over any delegated rule!)
    if is_sovereign_governance_path(canon):
        if principal in policy.sovereign_principals:
            return True, []
        return False, [f"ERR_UNAUTHORIZED_PATH_MODIFICATION:SOVEREIGN_GOVERNANCE_FLOOR_DENY:{raw_path}"]

    # Most-specific matching delegated rule (deny-wins on tie)
    matched: list[tuple[tuple[int, int], PathRule]] = []
    for rule in policy.delegated_rules:
        if _matches_glob(canon, rule.pattern):
            literal_segs = sum(1 for seg in rule.pattern.split("/") if "*" not in seg and "?" not in seg)
            matched.append(((literal_segs, len(rule.pattern)), rule))

    if not matched:
        if principal in policy.sovereign_principals:
            return True, []
        return False, [f"ERR_UNAUTHORIZED_PATH_MODIFICATION:DEFAULT_DENY:{raw_path}"]

    max_spec = max(spec for spec, _ in matched)
    top_rules = [r for spec, r in matched if spec == max_spec]
    if all(principal in r.allowed_principals for r in top_rules):
        return True, []
    return False, [f"ERR_UNAUTHORIZED_PATH_MODIFICATION:RULE_DENY:{raw_path}"]


def verify_commit_ssh_signature(
    repo: pathlib.Path,
    commit_sha: str,
    allowed_signers_content: str,
) -> tuple[bool, str, str]:
    """
    Verify native Git SSH Ed25519 commit signature against `allowed_signers_content`
    and extract the matched signer principal.
    """
    with tempfile.TemporaryDirectory(prefix="smard_git_sig_") as td:
        signers_file = pathlib.Path(td) / "allowed_signers"
        signers_file.write_text(allowed_signers_content, encoding="utf-8")

        # Use git verify-commit --raw with pinned gpg.ssh.allowedSignersFile
        proc = subprocess.run(
            [
                "git", "-C", str(repo),
                "-c", "gpg.format=ssh",
                "-c", f"gpg.ssh.allowedSignersFile={signers_file}",
                "verify-commit", "--raw", commit_sha,
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
        )
        combined = (proc.stdout + "\n" + proc.stderr)
        if proc.returncode != 0:
            return False, "", f"ERR_COMMIT_SIGNATURE_INVALID:UNSIGNED_OR_UNTRUSTED_COMMIT:{commit_sha}"

        for line in combined.splitlines():
            # Format: [GNUPG:] GOODSIG <principal> ... or Good "git" signature for <principal> with ED25519 key ...
            if line.startswith("[GNUPG:] GOODSIG "):
                principal = line.split("[GNUPG:] GOODSIG ", 1)[1].strip().split()[0]
                return True, principal, ""
            if 'Good "git" signature for ' in line:
                after = line.split('Good "git" signature for ', 1)[1]
                principal = after.split(" with ", 1)[0].strip()
                return True, principal, ""

        return False, "", f"ERR_COMMIT_SIGNATURE_INVALID:MISSING_GOODSIG_PRINCIPAL:{commit_sha}"


def _audit_tree_entries(
    repo: pathlib.Path,
    commit_sha: str,
    principal: str,
    policy: GuardPolicy,
) -> tuple[dict[str, tuple[str, str, str]], list[str]]:
    """
    Inspect every entry in `commit_sha`'s tree:
    - Cross-checks leaf paths against directory prefixes (`src/linkdir` vs `src/LINKDIR/payload.py`).
    - Inspects raw unstripped `120000` symlink blobs and blocks non-sovereign symlinks, control chars,
      chained symlinks, and directory symlinks whose target subtree contains protected governance files.
    - Blocks non-sovereign or orphan `160000` gitlinks lacking `.gitmodules`.
    """
    violations: list[str] = []
    p_ls = _git_bytes(repo, "ls-tree", "-r", "-z", commit_sha)
    if p_ls.returncode != 0:
        return {}, [f"ERR_GIT_LS_TREE_FAILED:{commit_sha}"]

    canon_leaves: dict[str, tuple[str, str, str]] = {}  # canon_path -> (raw_path, mode, oid)
    canon_dirs: dict[str, str] = {}  # canon_dir_prefix -> raw_example

    raw_records: list[tuple[str, str, str]] = []
    for rec in p_ls.stdout.split(b"\x00"):
        if not rec:
            continue
        meta_b, path_b = rec.split(b"\t", 1)
        try:
            raw_path = path_b.decode("utf-8")
            m_parts = meta_b.decode("ascii").split()
            mode, oid = m_parts[0], m_parts[2]
        except Exception:
            violations.append(f"ERR_NON_UTF8_TREE_PATH:{commit_sha}:{path_b.hex()}")
            continue
        raw_records.append((raw_path, mode, oid))

    for raw_path, mode, oid in raw_records:
        canon, path_issues = canonicalize_git_path(raw_path)
        violations.extend(f"{commit_sha}:{iss}" for iss in path_issues)
        if not canon:
            continue

        # Leaf-vs-Leaf case collision
        if canon in canon_leaves and canon_leaves[canon][0] != raw_path:
            violations.append(f"ERR_NTFS_CASE_COLLISION_IN_TREE:{commit_sha}:{raw_path}!={canon_leaves[canon][0]}")
        # Leaf-vs-Directory prefix collision (CVE-2021-21300 / CVE-2024-32002 class!)
        if canon in canon_dirs:
            violations.append(f"ERR_NTFS_FILE_DIR_COLLISION_IN_TREE:{commit_sha}:{raw_path}_vs_dir_{canon_dirs[canon]}")

        parts = canon.split("/")
        for depth in range(1, len(parts)):
            dir_pref = "/".join(parts[:depth])
            if dir_pref in canon_leaves:
                violations.append(
                    f"ERR_NTFS_FILE_DIR_COLLISION_IN_TREE:{commit_sha}:dir_{dir_pref}_vs_leaf_{canon_leaves[dir_pref][0]}"
                )
            canon_dirs.setdefault(dir_pref, raw_path)

        canon_leaves[canon] = (raw_path, mode, oid)

    # Special-mode checks (`120000` symlinks and `160000` gitlinks)
    has_gitmodules = ".gitmodules" in canon_leaves
    gitmodules_txt = ""
    if has_gitmodules:
        gm_oid = canon_leaves[".gitmodules"][2]
        p_gm = _git_bytes(repo, "cat-file", "blob", gm_oid)
        if p_gm.returncode == 0:
            gitmodules_txt = p_gm.stdout.decode("utf-8", errors="replace")

    for canon, (raw_path, mode, oid) in sorted(canon_leaves.items()):
        if mode == "120000":
            if principal not in policy.sovereign_principals:
                violations.append(f"ERR_UNAUTHORIZED_AGENT_SYMLINK_120000:{commit_sha}:{raw_path}")
                continue
            p_blob = _git_bytes(repo, "cat-file", "blob", oid)
            if p_blob.returncode != 0:
                violations.append(f"ERR_UNREADABLE_SYMLINK_BLOB:{commit_sha}:{raw_path}")
                continue
            raw_target_bytes = p_blob.stdout
            if any(b < 0x20 or b == 0x7F for b in raw_target_bytes):
                violations.append(f"ERR_CONTROL_CHAR_IN_SYMLINK_TARGET:{commit_sha}:{raw_path}")
                continue
            try:
                target_str = raw_target_bytes.decode("utf-8")
            except UnicodeDecodeError:
                violations.append(f"ERR_NON_UTF8_SYMLINK_TARGET:{commit_sha}:{raw_path}")
                continue
            # Resolve relative symlink target inside repo POSIX namespace without stripping whitespace
            parent_parts = canon.split("/")[:-1]
            resolved_parts = list(parent_parts)
            escaped = False
            for seg in target_str.replace("\\", "/").split("/"):
                if seg in {"", "."}:
                    if seg == "":
                        escaped = True
                    continue
                if seg == "..":
                    if not resolved_parts:
                        escaped = True
                        break
                    resolved_parts.pop()
                else:
                    if seg.endswith((" ", ".")) or seg.startswith(" "):
                        escaped = True
                    resolved_parts.append(gk._fold_unicode_rego_compatible(seg))
            if escaped or not resolved_parts:
                violations.append(f"ERR_ESCAPING_OR_INVALID_SYMLINK_120000:{commit_sha}:{raw_path}->{target_str!r}")
                continue
            target_canon = "/".join(resolved_parts)
            # Block chained symlinks and symlinks pointing to (or ancestor of) any protected governance file!
            if target_canon in canon_leaves and canon_leaves[target_canon][1] == "120000":
                violations.append(f"ERR_CHAINED_SYMLINK_120000:{commit_sha}:{raw_path}->{target_canon}")
            if is_sovereign_governance_path(target_canon) or any(
                (p == target_canon or p.startswith(target_canon + "/")) and is_sovereign_governance_path(p)
                for p in canon_leaves
            ):
                violations.append(f"ERR_SYMLINK_120000_TARGETS_PROTECTED_ZONE:{commit_sha}:{raw_path}->{target_canon}")

        elif mode == "160000":
            if principal not in policy.sovereign_principals:
                violations.append(f"ERR_UNAUTHORIZED_AGENT_GITLINK_160000:{commit_sha}:{raw_path}")
                continue
            if not has_gitmodules or f"path = {raw_path}" not in gitmodules_txt:
                violations.append(f"ERR_ORPHAN_GITLINK_160000:{commit_sha}:{raw_path}")
            if "ext::" in gitmodules_txt or "url = -" in gitmodules_txt or "url = ../" in gitmodules_txt:
                violations.append(f"ERR_UNSAFE_GITMODULES_URL:{commit_sha}:{raw_path}")

    return canon_leaves, violations


def audit_commit_range(
    *,
    repo: pathlib.Path,
    base_ref: str,
    head_ref: str,
    allowed_signers_content: str,
    policy: GuardPolicy | None = None,
    dsse_receipt_bytes: bytes | None = None,
    authorized_ci_pubkeys_hex: list[str] | None = None,
) -> GuardAuditResult:
    """
    Audit all commits in `base_ref..head_ref` across ALL parents (including octopus merges)
    plus total `base_ref -> head_ref` net diff, enforcing native SSH Ed25519 commit signatures,
    NTFS canonicalization, special-mode restrictions, and optional DSSE Witness verification.
    """
    eff_policy = policy or GuardPolicy()
    violations: list[str] = []

    p_base = _git_text(repo, "rev-parse", "--verify", f"{base_ref}^{{commit}}")
    p_head = _git_text(repo, "rev-parse", "--verify", f"{head_ref}^{{commit}}")
    if p_base.returncode != 0 or p_head.returncode != 0:
        return GuardAuditResult(False, 1, [], ["ERR_INVALID_REVISION_RANGE"])

    base_sha = p_base.stdout.strip().lower()
    head_sha = p_head.stdout.strip().lower()

    p_revs = _git_text(repo, "rev-list", "--reverse", f"{base_sha}..{head_sha}")
    if p_revs.returncode != 0:
        return GuardAuditResult(False, 1, [], ["ERR_GIT_REV_LIST_FAILED"])
    commits = [c.strip().lower() for c in p_revs.stdout.splitlines() if c.strip()]
    if not commits:
        return GuardAuditResult(False, 1, [], ["ERR_EMPTY_COMMIT_RANGE"])

    tip_principal = ""
    for c_sha in commits:
        sig_ok, principal, sig_err = verify_commit_ssh_signature(repo, c_sha, allowed_signers_content)
        if not sig_ok:
            violations.append(sig_err)
            continue
        if c_sha == head_sha:
            tip_principal = principal

        # Inspect tree collisions & special modes using Unified Canonicalizer
        c_leaves, tree_viols = _audit_tree_entries(repo, c_sha, principal, eff_policy)
        violations.extend(tree_viols)

        # Inspect diff against EVERY parent (blocks multi-parent / evil-merge rollback smuggling!)
        p_parents = _git_text(repo, "rev-list", "--parents", "-n", "1", c_sha)
        parts = p_parents.stdout.strip().split()
        parents = parts[1:]
        if not parents:
            p_dt = _git_bytes(repo, "diff-tree", "--root", "--no-commit-id", "--name-only", "-r", "-z", c_sha)
            parent_list = [None]
            diff_outputs = [p_dt.stdout]
        else:
            parent_list = parents
            diff_outputs = [
                _git_bytes(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", p_sha, c_sha).stdout
                for p_sha in parent_list
            ]

        for diff_out in diff_outputs:
            for path_b in diff_out.split(b"\x00"):
                if not path_b:
                    continue
                try:
                    raw_p = path_b.decode("utf-8")
                except UnicodeDecodeError:
                    violations.append(f"ERR_NON_UTF8_DIFF_PATH:{c_sha}:{path_b.hex()}")
                    continue
                ok_p, p_errs = authorize_path_for_principal(raw_p, principal, eff_policy)
                if not ok_p:
                    violations.extend(f"{c_sha}:{e}" for e in p_errs)

    # Also enforce authorization over the net base..head diff for the tip signer unless a sovereign signed in range
    p_net = _git_bytes(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", base_sha, head_sha)
    if p_net.returncode == 0 and tip_principal:
        for path_b in p_net.stdout.split(b"\x00"):
            if not path_b:
                continue
            raw_p = path_b.decode("utf-8", errors="replace")
            canon, _ = canonicalize_git_path(raw_p)
            if canon and is_sovereign_governance_path(canon) and tip_principal not in eff_policy.sovereign_principals:
                # Verify at least one sovereign commit explicitly authorized the exact blob at head_sha
                head_blob = _git_bytes(repo, "rev-parse", f"{head_sha}:{raw_p}").stdout.strip()
                sovereign_matched = False
                for c_sha in commits:
                    ok_s, princ_s, _ = verify_commit_ssh_signature(repo, c_sha, allowed_signers_content)
                    if ok_s and princ_s in eff_policy.sovereign_principals:
                        c_blob = _git_bytes(repo, "rev-parse", f"{c_sha}:{raw_p}").stdout.strip()
                        if c_blob == head_blob:
                            sovereign_matched = True
                            break
                if not sovereign_matched:
                    violations.append(f"ERR_NET_PROTECTED_DIFF_UNATTESTED_BY_SOVEREIGN:{raw_p}")

    # Optional DSSE Witness CI receipt check (pure cryptography, fail-closed!)
    if dsse_receipt_bytes is not None:
        p_htree = _git_text(repo, "rev-parse", "--verify", f"{head_sha}^{{tree}}")
        head_tree_sha = p_htree.stdout.strip().lower()
        dsse_res = va.verify_dsse_ci_test_attestation(
            envelope_bytes=dsse_receipt_bytes,
            expected_commit_sha40=head_sha,
            expected_tree_sha40=head_tree_sha,
            authorized_ci_pubkeys_hex=authorized_ci_pubkeys_hex or [],
        )
        if dsse_res.get("verified") is not True:
            violations.append(str(dsse_res.get("error", "ERR_DSSE_WITNESS_VERIFICATION_FAILED")))
        elif dsse_res.get("exit_code") != 0:
            violations.append(f"ERR_DSSE_TEST_EXIT_NONZERO:{dsse_res.get('exit_code')}")

    dedup = sorted(set(violations))
    return GuardAuditResult(allowed=(len(dedup) == 0), exit_code=(0 if not dedup else 1), checked_commits=commits, violations=dedup)
