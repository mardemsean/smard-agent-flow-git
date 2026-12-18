"""
Multi-Parent Git SSH Ed25519 Attestation & NTFS Path Governance Guard (protocol/guards/git_attestation_guard.py).

Remediated guarantees (C07 + A7 Ed25519-only enforcement):
1. Enforces `ssh-ed25519` exclusively in BOTH `allowed_signers` (`validate_ed25519_allowed_signers`,
   verifying 51-byte wire pubkey blobs and rejecting `ssh-rsa`, `ecdsa-*`, `sk-*`, and `cert-authority`)
   AND every commit's embedded `gpgsig` OpenSSH `SSHSIG` v1 envelope (`_verify_commit_sshsig_envelope_ed25519`,
   verifying 51-byte `ssh-ed25519` pubkey wire prefix and 83-byte `ssh-ed25519` signature wire prefix,
   plus `Good "git" signature for <principal> with ED25519 key ` from `git verify-commit --raw`).
2. Covers `*.cedar`, `*.cedarschema`, `.gitattributes`, `**/.gitattributes`, `.gitmodules`, `**/.gitmodules`,
   `capabilities.hermetic.json`, `**/capabilities.hermetic.json`, `CODEOWNERS` (with exact Linux casing
   checks on `.github/CODEOWNERS` / `docs/CODEOWNERS`), `protocol/**`, `.github/workflows/**`,
   `.github/actions/**`, `REQUIREMENT-ZERO.md`, and `PREFLIGHT-ADR.md`.
3. Non-disableable sovereign governance floor (`deny-wins` over any delegated rule).
4. Cross-checks leaf entries (`100644`, `100755`, `120000`, `160000`) against directory prefixes in every
   commit tree (`src/linkdir` vs `src/LINKDIR/payload.py`, CVE-2021-21300 / CVE-2024-32002 class),
   inspects raw unstripped symlink blobs, blocks symlinks targeting protected subtrees, and blocks
   orphan/unsafe `160000` gitlinks.
5. Delegates optional CI receipt verification to `verify_attestation.verify_dsse_ci_test_attestation`.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
import fnmatch
import pathlib
import struct
import subprocess
import sys
import tempfile

PROTOCOL_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402
import verify_attestation as va  # noqa: E402

ALLOWED_SSH_KEY_TYPE = "ssh-ed25519"
_ED25519_PUBKEY_WIRE_PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
_ED25519_PUBKEY_WIRE_LEN = 51
_ED25519_SIG_WIRE_PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x40"
_ED25519_SIG_WIRE_LEN = 83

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

    if is_sovereign_governance_path(canon):
        if principal in policy.sovereign_principals:
            return True, []
        return False, [f"ERR_UNAUTHORIZED_PATH_MODIFICATION:SOVEREIGN_GOVERNANCE_FLOOR_DENY:{raw_path}"]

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


def _tokenize_allowed_signers_line(line: str) -> list[str] | None:
    tokens: list[str] = []
    buf: list[str] = []
    in_quotes = False
    escape = False
    for ch in line:
        if escape:
            buf.append(ch)
            escape = False
            continue
        if ch == "\\" and in_quotes:
            buf.append(ch)
            escape = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
            continue
        if ch.isspace() and not in_quotes:
            if buf:
                tokens.append("".join(buf))
                buf = []
            continue
        buf.append(ch)
    if in_quotes or escape:
        return None
    if buf:
        tokens.append("".join(buf))
    return tokens


def _is_ssh_options_token(tok: str) -> tuple[bool, bool]:
    """Return `(is_options_token, has_disallowed_cert_authority)`."""
    parts: list[str] = []
    cur: list[str] = []
    in_q = False
    for ch in tok:
        if ch == '"':
            in_q = not in_q
            cur.append(ch)
        elif ch == "," and not in_q:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    if not parts or any(not p for p in parts):
        return False, False
    has_ca = False
    for p in parts:
        low = p.lower()
        if low == "cert-authority":
            has_ca = True
        elif low.startswith(("namespaces=", "valid-after=", "valid-before=")):
            continue
        else:
            return False, False
    return True, has_ca


def validate_ed25519_allowed_signers(allowed_signers_content: str) -> tuple[bool, str]:
    """Ensure every signer entry in `allowed_signers_content` uses `ssh-ed25519` exclusively."""
    valid_entries = 0
    for lineno, raw_line in enumerate(allowed_signers_content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        tokens = _tokenize_allowed_signers_line(stripped)
        if tokens is None or len(tokens) < 3:
            return False, f"ERR_MALFORMED_ALLOWED_SIGNERS_LINE:{lineno}"
        is_opt, has_ca = _is_ssh_options_token(tokens[1])
        if is_opt:
            if has_ca:
                return False, f"ERR_DISALLOWED_SSH_CERT_AUTHORITY:{lineno}"
            if len(tokens) < 4:
                return False, f"ERR_MALFORMED_ALLOWED_SIGNERS_LINE:{lineno}"
            key_type, key_b64 = tokens[2], tokens[3]
        else:
            key_type, key_b64 = tokens[1], tokens[2]

        if key_type != ALLOWED_SSH_KEY_TYPE:
            return False, f"ERR_DISALLOWED_SSH_KEY_TYPE:{key_type}"

        try:
            key_raw = base64.b64decode(key_b64, validate=True)
        except Exception:
            return False, f"ERR_INVALID_SSH_ED25519_KEY_BLOB:{lineno}"
        if len(key_raw) != _ED25519_PUBKEY_WIRE_LEN or not key_raw.startswith(_ED25519_PUBKEY_WIRE_PREFIX):
            return False, f"ERR_INVALID_SSH_ED25519_KEY_BLOB:{lineno}"
        valid_entries += 1

    if valid_entries == 0:
        return False, "ERR_ALLOWED_SIGNERS_EMPTY"
    return True, ""


def _read_ssh_wire_string(buf: bytes, offset: int) -> tuple[bytes, int] | None:
    if offset + 4 > len(buf):
        return None
    (slen,) = struct.unpack(">I", buf[offset : offset + 4])
    end = offset + 4 + slen
    if end > len(buf):
        return None
    return buf[offset + 4 : end], end


def _verify_commit_sshsig_envelope_ed25519(repo: pathlib.Path, commit_sha: str) -> tuple[bool, str]:
    """Verify the commit's embedded `gpgsig` OpenSSH `SSHSIG` envelope uses `ssh-ed25519` exclusively."""
    p_cat = _git_bytes(repo, "cat-file", "commit", commit_sha)
    if p_cat.returncode != 0:
        return False, f"ERR_COMMIT_SIGNATURE_INVALID:UNREADABLE_COMMIT:{commit_sha}"
    header_bytes = p_cat.stdout.split(b"\n\n", 1)[0]
    header_lines = header_bytes.decode("utf-8", errors="replace").splitlines()

    in_sig = False
    b64_chunks: list[str] = []
    found_sig = False
    for hl in header_lines:
        if hl.startswith("gpgsig -----BEGIN SSH SIGNATURE-----"):
            in_sig = True
            found_sig = True
            continue
        if in_sig:
            clean = hl[1:] if hl.startswith(" ") else hl
            if clean.strip() == "-----END SSH SIGNATURE-----":
                in_sig = False
                break
            b64_chunks.append(clean.strip())

    if not found_sig or in_sig or not b64_chunks:
        return False, f"ERR_COMMIT_SIGNATURE_INVALID:UNSIGNED_OR_UNTRUSTED_COMMIT:{commit_sha}"

    try:
        raw_sig = base64.b64decode("".join(b64_chunks), validate=True)
    except Exception:
        return False, f"ERR_COMMIT_SIGNATURE_INVALID:MALFORMED_SSHSIG_ARMOR:{commit_sha}"

    if len(raw_sig) < 10 or raw_sig[:6] != b"SSHSIG":
        return False, f"ERR_COMMIT_SIGNATURE_INVALID:INVALID_SSHSIG_MAGIC:{commit_sha}"
    (sig_ver,) = struct.unpack(">I", raw_sig[6:10])
    if sig_ver != 1:
        return False, f"ERR_COMMIT_SIGNATURE_INVALID:UNSUPPORTED_SSHSIG_VERSION:{sig_ver}:{commit_sha}"

    pub_res = _read_ssh_wire_string(raw_sig, 10)
    if pub_res is None:
        return False, f"ERR_COMMIT_SIGNATURE_INVALID:TRUNCATED_SSHSIG:{commit_sha}"
    pub_blob, pos = pub_res
    pub_kt_res = _read_ssh_wire_string(pub_blob, 0)
    if pub_kt_res is None:
        return False, f"ERR_COMMIT_SIGNATURE_INVALID:INVALID_SSHSIG_PUBKEY:{commit_sha}"
    pub_kt = pub_kt_res[0].decode("ascii", errors="replace")
    if pub_kt != ALLOWED_SSH_KEY_TYPE or len(pub_blob) != _ED25519_PUBKEY_WIRE_LEN or not pub_blob.startswith(_ED25519_PUBKEY_WIRE_PREFIX):
        return False, f"ERR_COMMIT_SIGNATURE_INVALID:NON_ED25519_SSH_SIGNATURE:{pub_kt}:{commit_sha}"

    for _ in range(3):
        step = _read_ssh_wire_string(raw_sig, pos)
        if step is None:
            return False, f"ERR_COMMIT_SIGNATURE_INVALID:TRUNCATED_SSHSIG:{commit_sha}"
        _, pos = step
    sig_res = _read_ssh_wire_string(raw_sig, pos)
    if sig_res is None or pos + 4 + len(sig_res[0]) != len(raw_sig):
        return False, f"ERR_COMMIT_SIGNATURE_INVALID:INVALID_SSHSIG_BLOB:{commit_sha}"
    sig_blob = sig_res[0]
    sig_kt_res = _read_ssh_wire_string(sig_blob, 0)
    sig_kt = sig_kt_res[0].decode("ascii", errors="replace") if sig_kt_res else "unknown"
    if sig_kt != ALLOWED_SSH_KEY_TYPE or len(sig_blob) != _ED25519_SIG_WIRE_LEN or not sig_blob.startswith(_ED25519_SIG_WIRE_PREFIX):
        return False, f"ERR_COMMIT_SIGNATURE_INVALID:NON_ED25519_SSH_SIGNATURE:{sig_kt}:{commit_sha}"

    return True, ""


def verify_commit_ssh_signature(
    repo: pathlib.Path,
    commit_sha: str,
    allowed_signers_content: str,
) -> tuple[bool, str, str]:
    """
    Verify native Git SSH Ed25519 commit signature against `allowed_signers_content`
    (enforcing `ssh-ed25519` keys exclusively) and extract the matched signer principal.
    """
    signers_ok, signers_err = validate_ed25519_allowed_signers(allowed_signers_content)
    if not signers_ok:
        return False, "", f"ERR_COMMIT_SIGNATURE_INVALID:{signers_err}:{commit_sha}"

    env_ok, env_err = _verify_commit_sshsig_envelope_ed25519(repo, commit_sha)
    if not env_ok:
        return False, "", env_err

    with tempfile.TemporaryDirectory(prefix="smard_git_sig_") as td:
        signers_file = pathlib.Path(td) / "allowed_signers"
        signers_file.write_text(allowed_signers_content, encoding="utf-8")

        proc = subprocess.run(
            [
                "git", "-C", str(repo),
                "-c", "gpg.format=ssh",
                "-c", f"gpg.ssh.allowedSignersFile={signers_file}",
                "verify-commit", "--raw", commit_sha,
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
        )
        combined = proc.stdout + "\n" + proc.stderr
        if proc.returncode != 0:
            return False, "", f"ERR_COMMIT_SIGNATURE_INVALID:UNSIGNED_OR_UNTRUSTED_COMMIT:{commit_sha}"

        for line in combined.splitlines():
            if 'Good "git" signature for ' in line and " with ED25519 key " in line:
                after = line.split('Good "git" signature for ', 1)[1]
                principal = after.split(" with ED25519 key ", 1)[0].strip()
                if principal:
                    return True, principal, ""

        return False, "", f"ERR_COMMIT_SIGNATURE_INVALID:MISSING_ED25519_GOODSIG_PRINCIPAL:{commit_sha}"


def _audit_tree_entries(
    repo: pathlib.Path,
    commit_sha: str,
    principal: str,
    policy: GuardPolicy,
) -> tuple[dict[str, tuple[str, str, str]], list[str]]:
    violations: list[str] = []
    p_ls = _git_bytes(repo, "ls-tree", "-r", "-z", commit_sha)
    if p_ls.returncode != 0:
        return {}, [f"ERR_GIT_LS_TREE_FAILED:{commit_sha}"]

    canon_leaves: dict[str, tuple[str, str, str]] = {}
    canon_dirs: dict[str, str] = {}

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

        if canon in canon_leaves and canon_leaves[canon][0] != raw_path:
            violations.append(f"ERR_NTFS_CASE_COLLISION_IN_TREE:{commit_sha}:{raw_path}!={canon_leaves[canon][0]}")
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

    signers_ok, signers_err = validate_ed25519_allowed_signers(allowed_signers_content)
    if not signers_ok:
        return GuardAuditResult(False, 1, commits, [f"ERR_COMMIT_SIGNATURE_INVALID:{signers_err}"])

    tip_principal = ""
    for c_sha in commits:
        sig_ok, principal, sig_err = verify_commit_ssh_signature(repo, c_sha, allowed_signers_content)
        if not sig_ok:
            violations.append(sig_err)
            continue
        if c_sha == head_sha:
            tip_principal = principal

        _c_leaves, tree_viols = _audit_tree_entries(repo, c_sha, principal, eff_policy)
        violations.extend(tree_viols)

        p_parents = _git_text(repo, "rev-list", "--parents", "-n", "1", c_sha)
        parts = p_parents.stdout.strip().split()
        parents = parts[1:]
        if not parents:
            p_dt = _git_bytes(repo, "diff-tree", "--root", "--no-commit-id", "--name-only", "-r", "-z", c_sha)
            diff_outputs = [p_dt.stdout]
        else:
            diff_outputs = [
                _git_bytes(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", p_sha, c_sha).stdout
                for p_sha in parents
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

    p_net = _git_bytes(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", base_sha, head_sha)
    if p_net.returncode == 0 and tip_principal:
        for path_b in p_net.stdout.split(b"\x00"):
            if not path_b:
                continue
            raw_p = path_b.decode("utf-8", errors="replace")
            canon, _ = canonicalize_git_path(raw_p)
            if canon and is_sovereign_governance_path(canon) and tip_principal not in eff_policy.sovereign_principals:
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
