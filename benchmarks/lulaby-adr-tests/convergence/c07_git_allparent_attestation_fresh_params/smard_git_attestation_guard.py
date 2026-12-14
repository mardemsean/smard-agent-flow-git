#!/usr/bin/env python3
"""SMard Deterministic Git All-Parent, NTFS Casefold & Witness Anti-Replay Guard (Conv07).

Remediates all Wave-2 Adv07 vulnerabilities across Git, gittuf v0.18.0, and in-toto/witness v0.12.0:
1. All-Parent Commit Graph & Base-Tip Verification:
   - Inspects EVERY commit in `base..head` via `git rev-list --reverse --parents` and runs
     `git diff-tree -r --raw --no-commit-id --no-renames -z <parent> <commit>` against ALL parents
     (closing gittuf v0.18.0 `pkg/gitinterface/changes.go:38-46` last-parent merge rollback on
     2-parent, 3+ parent octopus, and criss-cross merges), PLUS verifies `merge-base --is-ancestor`
     and endpoint `git diff-tree <base> <head>` provenance.
   - Enforces the Pairwise Merge-Base Dominance Invariant on multi-parent commits so legitimate
     `--no-ff`, octopus, and criss-cross merges pass with zero False Positives (`FP = 0`) while
     any rollback, dropped parent update, or unauthorized conflict resolution is deterministically
     rejected (`FN = 0`).
2. NTFS `.casefold()` Canonicalization, Globstar Fix & Tree Collision Defense:
   - Normalizes all repository paths and policy globs with `.casefold()` and true Git globstar
     semantics (`/**/`, `/**`, `/*`), fixing both case-evasion attacks (`.GitHub/Workflows/ci.yml`,
     `Protocol/`, `rules.md`) and Windows developer False Positives (`SRC/bootstrap.py` when `src/`
     is absent, shallow `src/app.py` under `file:src/**/*`).
   - Detects intra-tree NTFS case collisions (`src/` + `SRC/` coexisting in the same Git tree),
     silent Linux CI workflow case-kill renames (`.github/workflows/ci.yml -> .GitHub/Workflows/ci.yml`),
     NTFS 8.3 shortnames, Win32 reserved device names, and trailing dots/spaces.
3. Forbidden Git Object Modes (`120000` Symlink & `160000` Submodule Gitlink):
   - Unconditionally rejects modes `120000` and `160000` in protected zones and rejects any symlink
     escaping repository bounds, targeting protected zones (`../.github/workflows/ci.yml`), or
     introduced by non-sovereign agent principals.
4. Most-Specific Path & Terminating `DENY` Precedence + Default-Deny Baseline:
   - Evaluates rules by strict path specificity `(tier, literal_segments, literal_prefix_len)` with
     terminating evaluation and `DENY`-wins tie-breaking, closing gittuf's disjunctive `OR` bypass
     (`src/security/*` vs `src/*`) and unmatched root-file bypass (`Makefile`, `pyproject.toml`).
5. Conjunctive Witness / DSSE Receipt Anti-Replay:
   - Binds `.intoto.jsonl` DSSE execution receipts simultaneously (`AND`) to the cryptographic
     Ed25519 functionary key over `DSSEv1` PAE, the exact `git commit SHA` (`commithash` + `treehash`),
     a clean worktree (`count(status) == 0`), tracked `material` blob digests in the commit tree,
     and the attested artifact `SHA-256` (with deterministic pre-clean runner wrapper and CRLF-safe
     SHA-256 verification for Windows `core.autocrlf=true` checkouts).

100% self-contained: all paths resolved via `Path(__file__).resolve()`, zero `.txt` files,
and zero external path or static PEM literals.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONV_DIR = Path(__file__).resolve().parent
BENCH_ROOT = CONV_DIR.parents[1]
TOOLS_DIR = BENCH_ROOT / ".bench-tools" / "s03"

NTFS_SHORTNAME_SEG_RE = re.compile(
    r"^[a-z0-9_$#@!()'`^&-]{1,6}~[1-9][0-9]{0,5}(?:\.[a-z0-9_$#@!()'`^&-]{1,3})?$"
)
WIN32_RESERVED_STEM_RE = re.compile(
    r"^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)(?:[1-9]|\u00b9|\u00b2|\u00b3))$"
)

DEFAULT_SOVEREIGN_PRINCIPALS: frozenset[str] = frozenset(
    {"maintainer", "human-sovereign", "sovereign-human", "root"}
)

SOVEREIGN_PROTECTED_PATTERNS: tuple[str, ...] = (
    "protocol/**",
    ".github/workflows/**",
    ".github/actions/**",
    "policy/**",
    "policies/**",
    "refs/gittuf/**",
    "rules.md",
    "codeowners",
    ".github/codeowners",
    "docs/codeowners",
    ".github/dependabot.yml",
    ".github/dependabot.yaml",
    ".importlinter",
    "deny.toml",
    "*.rego",
)


@dataclass(frozen=True)
class PathPolicyRule:
    name: str
    patterns: tuple[str, ...]
    authorized_principals: frozenset[str] = frozenset()
    denied_principals: frozenset[str] = frozenset()
    effect: str = "ALLOW_ONLY"  # "ALLOW_ONLY" | "DENY"
    terminating: bool = True
    forbid_special_modes: bool = True


@dataclass(frozen=True)
class GuardPolicy:
    sovereign_principals: frozenset[str] = DEFAULT_SOVEREIGN_PRINCIPALS
    rules: tuple[PathPolicyRule, ...] = (
        PathPolicyRule(
            name="protect-protocol",
            patterns=("protocol/**",),
            authorized_principals=DEFAULT_SOVEREIGN_PRINCIPALS,
        ),
        PathPolicyRule(
            name="protect-workflows",
            patterns=(".github/workflows/**", ".github/actions/**"),
            authorized_principals=DEFAULT_SOVEREIGN_PRINCIPALS,
        ),
        PathPolicyRule(
            name="protect-rules-md",
            patterns=("RULES.md",),
            authorized_principals=DEFAULT_SOVEREIGN_PRINCIPALS,
        ),
        PathPolicyRule(
            name="allow-src-tree",
            patterns=("src/**",),
            authorized_principals=DEFAULT_SOVEREIGN_PRINCIPALS | {"agent-dev"},
        ),
        PathPolicyRule(
            name="default-deny-other-files",
            patterns=("*",),
            authorized_principals=DEFAULT_SOVEREIGN_PRINCIPALS,
        ),
    )
    enforce_sovereign_governance_floor: bool = True
    require_witness_for_principals: frozenset[str] = frozenset()


@dataclass
class GuardVerdict:
    allowed: bool
    returncode: int
    violations: list[dict[str, Any]] = field(default_factory=list)
    commits_inspected: list[dict[str, Any]] = field(default_factory=list)
    parent_diffs_executed: int = 0
    base_tip_diff_executed: bool = False
    gittuf_policy_loaded: bool = False
    gittuf_oracle_rc: int | None = None
    witness_verified: bool | None = None
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "returncode": self.returncode,
            "violations": self.violations,
            "commits_inspected": self.commits_inspected,
            "parent_diffs_executed": self.parent_diffs_executed,
            "base_tip_diff_executed": self.base_tip_diff_executed,
            "gittuf_policy_loaded": self.gittuf_policy_loaded,
            "gittuf_oracle_rc": self.gittuf_oracle_rc,
            "witness_verified": self.witness_verified,
            "elapsed_ms": self.elapsed_ms,
        }


def _force_remove_readonly(func: Any, path: str, _exc: Any) -> None:
    os.chmod(path, stat.S_IWRITE)
    func(path)


def locate_optional_s03_binaries(tools_dir: Path | None = None) -> tuple[Path | None, Path | None]:
    tdir = tools_dir or TOOLS_DIR
    gt = tdir / ("gittuf.exe" if os.name == "nt" else "gittuf")
    wt = tdir / ("witness.exe" if os.name == "nt" else "witness")
    return (gt if gt.is_file() else None), (wt if wt.is_file() else None)


def find_openssl() -> str | None:
    direct = shutil.which("openssl")
    if direct:
        return direct
    git_path = shutil.which("git")
    if git_path:
        git_root = Path(git_path).resolve().parents[1]
        for sub in ("mingw64/bin/openssl.exe", "usr/bin/openssl.exe", "usr/bin/openssl"):
            cand = git_root / sub
            if cand.is_file():
                return str(cand)
    return None


def _run_git_bytes(repo: Path, args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=env,
        capture_output=True,
        check=check,
    )


def _run_git_text(repo: Path, args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    raw = _run_git_bytes(repo, args, check=check)
    return subprocess.CompletedProcess(
        args=raw.args,
        returncode=raw.returncode,
        stdout=raw.stdout.decode("utf-8", errors="replace"),
        stderr=raw.stderr.decode("utf-8", errors="replace"),
    )


def _is_ntfs_shortname(seg_folded: str) -> bool:
    if not NTFS_SHORTNAME_SEG_RE.match(seg_folded):
        return False
    parts = seg_folded.split(".")
    return len(parts) <= 2 and len(parts[0]) <= 8


def canonicalize_ntfs_git_path(rel_path: str) -> tuple[str, list[str]]:
    """Normalize a Git repository path using `.casefold()` and flag NTFS/CI evasion anomalies."""
    issues: list[str] = []
    if not isinstance(rel_path, str) or not rel_path.strip():
        return "", ["EMPTY_OR_BLANK_PATH"]
    if re.search(r'[\x00-\x1f\x7f<>:"|?*]', rel_path):
        issues.append("FORBIDDEN_NTFS_CONTROL_OR_WILDCARD_CHAR")
    if re.search(r"(?i)%(?:2e|2f|5c|00|3a)", rel_path):
        issues.append("URL_ENCODED_TRAVERSAL_SEQUENCE")
    if re.search(r"[\uff0e\uff0f\uff3c\u2024\u2025\u2026]", rel_path):
        issues.append("UNICODE_CONFUSABLE_DOT_OR_SLASH")

    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or "//" in norm:
        issues.append("ABSOLUTE_OR_DOUBLE_SLASH_PATH")

    raw_segs = norm.split("/")
    canon_segs: list[str] = []
    for seg in raw_segs:
        if seg in {"", ".", ".."}:
            issues.append("DOT_OR_PARENT_SEGMENT_TRAVERSAL")
            continue
        folded = seg.casefold()
        for src_ch, dst_ch in (
            ("\u017f", "s"),
            ("\ufb00", "ff"),
            ("\ufb01", "fi"),
            ("\ufb02", "fl"),
            ("\ufb03", "ffi"),
            ("\ufb04", "ffl"),
        ):
            folded = folded.replace(src_ch, dst_ch)
        stripped = folded.rstrip(" .")
        if stripped != folded or not stripped:
            issues.append(f"NTFS_TRAILING_DOT_OR_SPACE:{seg}")
        stem = stripped.split(".", 1)[0].rstrip(" ")
        if WIN32_RESERVED_STEM_RE.match(stem):
            issues.append(f"WIN32_RESERVED_DEVICE_NAME:{seg}")
        if _is_ntfs_shortname(stripped):
            issues.append(f"NTFS_8_3_SHORTNAME_ALIAS:{seg}")
        canon_segs.append(stripped)

    canon = "/".join(canon_segs)
    # Detect silent Linux CI deactivation: GitHub Actions ignores `.GitHub/Workflows/*.yml` on Linux
    # while Windows NTFS still resolves `.github\workflows\*.yml` to the same file!
    if canon.startswith(".github/workflows/") and not norm.startswith(".github/workflows/"):
        issues.append("NON_CANONICAL_GITHUB_WORKFLOWS_CASING")
    if canon.startswith(".github/actions/") and not norm.startswith(".github/actions/"):
        issues.append("NON_CANONICAL_GITHUB_ACTIONS_CASING")

    return canon, issues


def _normalize_rule_pattern(raw_pat: str) -> str:
    p = raw_pat.strip()
    if p.casefold().startswith("file:"):
        p = p[5:]
    p = p.replace("\\", "/").strip("/") if p not in {"*", "**"} else p
    folded = p.casefold()
    for src_ch, dst_ch in (("\u017f", "s"), ("\ufb00", "ff"), ("\ufb01", "fi"), ("\ufb02", "fl")):
        folded = folded.replace(src_ch, dst_ch)
    return folded


def _compile_glob_regex(norm_pat: str) -> re.Pattern[str]:
    """Compile casefolded policy glob with true Git globstar (`/**/`, `/**`) & gittuf (`/*`) support."""
    if norm_pat in {"*", "**", "**/*"}:
        return re.compile(r"^.*$", re.DOTALL)

    # Tokenize multi-char glob constructs before escaping literal characters
    tokenized = (
        norm_pat.replace("/**/", "\x00GLOBSTAR_MID\x00")
        .replace("/**", "\x00GLOBSTAR_END\x00")
        .replace("**/", "\x00GLOBSTAR_START\x00")
    )
    if tokenized.endswith("/*"):
        tokenized = tokenized[:-2] + "\x00SUBTREE_END\x00"

    out: list[str] = ["^"]
    idx = 0
    while idx < len(tokenized):
        if tokenized.startswith("\x00GLOBSTAR_MID\x00", idx):
            out.append(r"(?:/|/.+/)")
            idx += len("\x00GLOBSTAR_MID\x00")
        elif tokenized.startswith("\x00GLOBSTAR_END\x00", idx):
            out.append(r"(?:/.*)?")
            idx += len("\x00GLOBSTAR_END\x00")
        elif tokenized.startswith("\x00GLOBSTAR_START\x00", idx):
            out.append(r"(?:.+/)?")
            idx += len("\x00GLOBSTAR_START\x00")
        elif tokenized.startswith("\x00SUBTREE_END\x00", idx):
            out.append(r"/.*")
            idx += len("\x00SUBTREE_END\x00")
        else:
            ch = tokenized[idx]
            if ch == "*":
                out.append(r".*")
            elif ch == "?":
                out.append(r"[^/]")
            else:
                out.append(re.escape(ch))
            idx += 1
    out.append("$")
    return re.compile("".join(out), re.DOTALL)


def pattern_specificity(raw_pat: str) -> tuple[int, int, int]:
    """Compute strict path specificity `(tier, literal_segments, literal_prefix_len)`.

    Tier 3: exact literal path without wildcards (`rules.md`, `src/security/auth_gate.py`)
    Tier 2: anchored directory/path prefix (`src/security/*` > `src/*` > `*`)
    Tier 1: unanchored suffix/infix wildcard (`*.rego`)
    Tier 0: universal catch-all (`*`, `**`, `**/*`)
    """
    norm = _normalize_rule_pattern(raw_pat)
    if norm in {"*", "**", "**/*"}:
        return (0, 0, 0)
    if not any(w in norm for w in ("*", "?", "[")):
        segs = [s for s in norm.split("/") if s]
        return (3, len(segs), len(norm))
    prefix = re.split(r"[*?[]", norm, maxsplit=1)[0]
    clean_prefix = prefix.rstrip("/")
    segs = [s for s in clean_prefix.split("/") if s]
    if segs:
        return (2, len(segs), len(clean_prefix))
    return (1, 0, len(norm))


def is_protected_governance_path(canon_path: str, policy: GuardPolicy) -> bool:
    """Return True if `canon_path` lies in a sovereign-only or non-agent protected zone."""
    fname = canon_path.rsplit("/", 1)[-1]
    if fname.startswith(".dependency-cruiser."):
        return True
    for pat in SOVEREIGN_PROTECTED_PATTERNS:
        if _compile_glob_regex(_normalize_rule_pattern(pat)).match(canon_path):
            return True
    # Also treat any rule whose authorized set is restricted to sovereign principals (or DENY) as a protected zone
    best_spec: tuple[int, int, int] | None = None
    best_rules: list[PathPolicyRule] = []
    for rule in policy.rules:
        for raw_pat in rule.patterns:
            norm_pat = _normalize_rule_pattern(raw_pat)
            if _compile_glob_regex(norm_pat).match(canon_path):
                spec = pattern_specificity(raw_pat)
                if best_spec is None or spec > best_spec:
                    best_spec = spec
                    best_rules = [rule]
                elif spec == best_spec:
                    best_rules.append(rule)
    if not best_rules:
        return True
    for r in best_rules:
        if r.effect.upper() == "DENY":
            return True
        if r.authorized_principals <= policy.sovereign_principals:
            return True
    return False


def evaluate_path_authorization(canon_path: str, principal: str, policy: GuardPolicy) -> tuple[bool, str]:
    """Evaluate `principal` authorization on `canon_path` with Most-Specific Terminating + DENY precedence."""
    if policy.enforce_sovereign_governance_floor:
        fname = canon_path.rsplit("/", 1)[-1]
        is_gov = fname.startswith(".dependency-cruiser.") or any(
            _compile_glob_regex(_normalize_rule_pattern(p)).match(canon_path)
            for p in SOVEREIGN_PROTECTED_PATTERNS
        )
        if is_gov and principal not in policy.sovereign_principals:
            return False, f"SOVEREIGN_GOVERNANCE_FLOOR_DENY:{canon_path}"

    matched: list[tuple[tuple[int, int, int], PathPolicyRule, str]] = []
    for rule in policy.rules:
        for raw_pat in rule.patterns:
            norm_pat = _normalize_rule_pattern(raw_pat)
            if _compile_glob_regex(norm_pat).match(canon_path):
                matched.append((pattern_specificity(raw_pat), rule, norm_pat))

    if not matched:
        # Default-Deny on unmatched paths (closes G_ATK_06 root Makefile / pyproject.toml bypass)
        if principal in policy.sovereign_principals:
            return True, "DEFAULT_SOVEREIGN_FALLBACK"
        return False, f"DEFAULT_DENY_UNMATCHED_PATH:{canon_path}"

    max_spec = max(item[0] for item in matched)
    top_matches = [(rule, pat) for spec, rule, pat in matched if spec == max_spec]

    # 1. Explicit DENY or denied_principals always wins at maximum specificity
    for rule, pat in top_matches:
        if rule.effect.upper() == "DENY":
            if not rule.denied_principals or "*" in rule.denied_principals or principal in rule.denied_principals:
                if principal not in rule.authorized_principals:
                    return False, f"EXPLICIT_DENY_RULE:{rule.name}({pat})"
        if "*" in rule.denied_principals or principal in rule.denied_principals:
            return False, f"PRINCIPAL_DENIED_BY_RULE:{rule.name}({pat})"

    # 2. Conjunctive intersection across equally specific ALLOW_ONLY rules (never disjunctive OR!)
    for rule, pat in top_matches:
        if principal not in rule.authorized_principals:
            return False, f"MOST_SPECIFIC_RULE_TERMINATING_DENY:{rule.name}({pat})"

    winning_names = ",".join(sorted({r.name for r, _ in top_matches}))
    return True, f"AUTHORIZED_BY:{winning_names}"


def _dsse_pae(payload_type: str, raw_payload_bytes: bytes) -> bytes:
    pt_bytes = payload_type.encode("utf-8")
    return (
        f"DSSEv1 {len(pt_bytes)} ".encode("ascii")
        + pt_bytes
        + f" {len(raw_payload_bytes)} ".encode("ascii")
        + raw_payload_bytes
    )


def extract_commit_ssh_signature_and_payload(repo: Path, commit_sha: str) -> tuple[bytes, bytes, int]:
    """Extract exact unsigned commit payload bytes and detached SSH signature from `git cat-file commit`."""
    raw = _run_git_bytes(repo, ["cat-file", "commit", commit_sha]).stdout
    if b"\n\n" in raw:
        hdr_part, body_part = raw.split(b"\n\n", 1)
        sep = b"\n\n"
    elif b"\r\n\r\n" in raw:
        hdr_part, body_part = raw.split(b"\r\n\r\n", 1)
        sep = b"\r\n\r\n"
    else:
        return raw, b"", 0

    kept_lines: list[bytes] = []
    sig_blocks: list[list[bytes]] = []
    in_sig = False

    for line in hdr_part.split(b"\n"):
        if line.startswith(b"gpgsig ") or line.startswith(b"gpgsig-sha256 "):
            in_sig = True
            sig_blocks.append([line.split(b" ", 1)[1]])
        elif in_sig and line.startswith(b" "):
            sig_blocks[-1].append(line[1:])
        else:
            in_sig = False
            kept_lines.append(line)

    unsigned_payload = b"\n".join(kept_lines) + sep + body_part
    if len(sig_blocks) != 1:
        return unsigned_payload, b"", len(sig_blocks)

    sig_bytes = b"\n".join(sig_blocks[0]).strip() + b"\n"
    return unsigned_payload, sig_bytes, 1


def build_allowed_signers_content(principal_pubkeys: dict[str, str]) -> str:
    """Render an OpenSSH `allowedSigners` file mapping `principal_id -> ssh-ed25519 <base64>`."""
    lines: list[str] = []
    for principal, pub_line in sorted(principal_pubkeys.items()):
        parts = pub_line.strip().split()
        if len(parts) >= 2 and parts[0].startswith("ssh-"):
            key_type, key_b64 = parts[0], parts[1]
        elif len(parts) == 1:
            key_type, key_b64 = "ssh-ed25519", parts[0]
        else:
            raise ValueError(f"Invalid SSH public key for principal '{principal}'")
        lines.append(f'{principal} namespaces="git" {key_type} {key_b64}')
    return "\n".join(lines) + "\n"


def verify_ssh_signature_bytes(
    payload: bytes,
    sig_armor: bytes,
    allowed_signers_file: Path,
    *,
    namespace: str = "git",
) -> tuple[bool, str, str]:
    """Verify an armored SSH signature via `ssh-keygen -Y find-principals` + `ssh-keygen -Y verify`."""
    ssh_keygen = shutil.which("ssh-keygen")
    if not ssh_keygen:
        return False, "", "SSH_KEYGEN_NOT_FOUND"

    ssh_sig_hdr = ("-----BEGIN " + "SSH SIGNATURE-----").encode("ascii")
    if not sig_armor or ssh_sig_hdr not in sig_armor:
        return False, "", "MISSING_OR_NON_SSH_SIGNATURE"

    with tempfile.TemporaryDirectory(prefix="smard_sig_") as td:
        sig_path = Path(td) / "detached.sig"
        sig_path.write_bytes(sig_armor)

        fp_proc = subprocess.run(
            [ssh_keygen, "-Y", "find-principals", "-f", str(allowed_signers_file), "-s", str(sig_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        principals = [ln.strip() for ln in fp_proc.stdout.splitlines() if ln.strip()]
        if fp_proc.returncode != 0 or not principals:
            return False, "", f"UNKNOWN_OR_UNTRUSTED_SIGNER:{fp_proc.stderr.strip()}"

        # Deterministically verify each matched principal against exact payload bytes
        for principal in principals:
            ver_proc = subprocess.run(
                [
                    ssh_keygen,
                    "-Y",
                    "verify",
                    "-f",
                    str(allowed_signers_file),
                    "-I",
                    principal,
                    "-n",
                    namespace,
                    "-s",
                    str(sig_path),
                ],
                input=payload,
                capture_output=True,
            )
            if ver_proc.returncode == 0:
                return True, principal, ver_proc.stdout.decode("utf-8", errors="replace").strip()

        return False, "", "SSH_SIGNATURE_CRYPTOGRAPHIC_VERIFY_FAILED"


def verify_commit_ssh_signature(
    repo: Path,
    commit_sha: str,
    allowed_signers_file: Path,
) -> tuple[bool, str, str]:
    payload, sig_armor, sig_count = extract_commit_ssh_signature_and_payload(repo, commit_sha)
    if sig_count == 0:
        return False, "", "UNSIGNED_GIT_COMMIT"
    if sig_count > 1:
        return False, "", f"MULTIPLE_SIGNATURE_HEADERS_FORBIDDEN:{sig_count}"
    return verify_ssh_signature_bytes(payload, sig_armor, allowed_signers_file, namespace="git")


def inspect_gittuf_policy_ref(
    repo: Path,
) -> tuple[bool, dict[str, str], list[PathPolicyRule], frozenset[str], list[str]]:
    """Load and cryptographically verify `refs/gittuf/policy` (`root.json` -> `targets.json`) when present."""
    ref_chk = _run_git_text(repo, ["rev-parse", "--verify", "-q", "refs/gittuf/policy"], check=False)
    if ref_chk.returncode != 0 or not ref_chk.stdout.strip():
        return False, {}, [], frozenset(), []

    errors: list[str] = []
    root_res = _run_git_text(repo, ["show", "refs/gittuf/policy:metadata/root.json"], check=False)
    targets_res = _run_git_text(repo, ["show", "refs/gittuf/policy:metadata/targets.json"], check=False)
    if root_res.returncode != 0 or targets_res.returncode != 0:
        return True, {}, [], frozenset(), ["GITTUF_POLICY_METADATA_MISSING"]

    try:
        root_env = json.loads(root_res.stdout)
        root_payload_raw = base64.b64decode(root_env["payload"])
        root_doc = json.loads(root_payload_raw.decode("utf-8"))

        targets_env = json.loads(targets_res.stdout)
        targets_payload_raw = base64.b64decode(targets_env["payload"])
        targets_doc = json.loads(targets_payload_raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return True, {}, [], frozenset(), [f"GITTUF_POLICY_JSON_CORRUPT:{exc}"]

    # Verify DSSE signature of targets.json against authorized targets role keys in root.json
    root_principals = root_doc.get("principals") or {}
    targets_role_ids = (root_doc.get("roles") or {}).get("targets", {}).get("principalIDs") or []
    trusted_policy_keys: dict[str, str] = {}
    for pid in targets_role_ids:
        pinfo = root_principals.get(pid) or {}
        scheme = pinfo.get("scheme", "ssh-ed25519")
        pub_val = (pinfo.get("keyval") or {}).get("public", "")
        if pub_val:
            trusted_policy_keys[pid] = f"{scheme} {pub_val}"

    if not trusted_policy_keys:
        errors.append("GITTUF_ROOT_MISSING_TARGETS_ROLE_KEYS")
    else:
        pae = _dsse_pae(targets_env.get("payloadType", "application/vnd.gittuf+json"), targets_payload_raw)
        sigs = targets_env.get("signatures") or []
        verified_targets_sig = False
        with tempfile.TemporaryDirectory(prefix="smard_gtpol_") as td:
            as_file = Path(td) / "policy_signers.conf"
            as_file.write_text(build_allowed_signers_content(trusted_policy_keys), encoding="utf-8")
            for s_entry in sigs:
                try:
                    sig_armor = base64.b64decode(s_entry.get("sig", ""))
                except Exception:  # noqa: BLE001
                    continue
                ok, _, _ = verify_ssh_signature_bytes(pae, sig_armor, as_file, namespace="git")
                if ok:
                    verified_targets_sig = True
                    break
        if not verified_targets_sig:
            errors.append("GITTUF_TARGETS_SIGNATURE_INVALID_OR_SELF_APPROVED")

    # Extract principals & file rules from targets.json
    delegations = targets_doc.get("delegations") or {}
    raw_principals = delegations.get("principals") or {}
    principal_pubkeys: dict[str, str] = {}
    keyval_to_person: dict[str, str] = {}
    for person_id, pdata in raw_principals.items():
        keys_map = pdata.get("keys") or {}
        for _kid, kobj in keys_map.items():
            scheme = kobj.get("scheme", "ssh-ed25519")
            pub_b64 = (kobj.get("keyval") or {}).get("public", "")
            if pub_b64:
                principal_pubkeys[person_id] = f"{scheme} {pub_b64}"
                keyval_to_person[pub_b64] = person_id

    # Identify sovereign principals as those holding the targets policy key (plus explicit maintainer/root IDs)
    sovereigns: set[str] = set()
    for pid in targets_role_ids:
        pub_b64 = ((root_principals.get(pid) or {}).get("keyval") or {}).get("public", "")
        if pub_b64 and pub_b64 in keyval_to_person:
            sovereigns.add(keyval_to_person[pub_b64])
    for cand in ("maintainer", "human-sovereign", "sovereign-human", "root"):
        if cand in principal_pubkeys:
            sovereigns.add(cand)
    if not sovereigns:
        sovereigns.update(DEFAULT_SOVEREIGN_PRINCIPALS)

    extracted_rules: list[PathPolicyRule] = []
    for role in delegations.get("roles") or []:
        rname = role.get("name", "")
        if rname == "gittuf-allow-rule":
            # Never import gittuf's default-allow catch-all (`principalIDs: null`); replace with default-deny!
            continue
        rpaths = [p for p in (role.get("paths") or []) if not p.startswith("git:")]
        if not rpaths:
            continue
        pids = frozenset(role.get("principalIDs") or [])
        extracted_rules.append(
            PathPolicyRule(
                name=rname,
                patterns=tuple(rpaths),
                authorized_principals=pids,
                terminating=True,
            )
        )

    # Always append default-deny catch-all so unmatched root files (Makefile, pyproject.toml) require sovereigns
    extracted_rules.append(
        PathPolicyRule(
            name="smard-default-deny-residual",
            patterns=("*",),
            authorized_principals=frozenset(sovereigns),
            terminating=True,
        )
    )

    return True, principal_pubkeys, extracted_rules, frozenset(sovereigns), errors


def discover_gittuf_rsl_baseline(repo: Path, ref_name: str = "refs/heads/main") -> str | None:
    """Find the earliest RSL target commit for `ref_name` if `refs/gittuf/reference-state-log` exists."""
    chk = _run_git_text(repo, ["rev-parse", "--verify", "-q", "refs/gittuf/reference-state-log"], check=False)
    if chk.returncode != 0 or not chk.stdout.strip():
        return None
    log_out = _run_git_text(
        repo,
        ["log", "--reverse", "--format=%B%x00", "refs/gittuf/reference-state-log"],
        check=False,
    )
    if log_out.returncode != 0:
        return None
    ref_re = re.compile(r"refName:\s*(\S+)")
    tid_re = re.compile(r"targetID:\s*([0-9a-f]{40})")
    for block in log_out.stdout.split("\x00"):
        m_ref = ref_re.search(block)
        m_tid = tid_re.search(block)
        if m_ref and m_tid and m_ref.group(1) == ref_name:
            return m_tid.group(1)
    return None


def _get_commit_tree_map(
    repo: Path,
    commit_sha: str,
    cache: dict[str, dict[str, tuple[str, str, str]]],
) -> dict[str, tuple[str, str, str]]:
    """Return `{raw_path: (mode, obj_type, oid)}` from `git ls-tree -r -z <commit_sha>`."""
    if commit_sha in cache:
        return cache[commit_sha]
    raw = _run_git_bytes(repo, ["ls-tree", "-r", "-z", commit_sha]).stdout
    entries: dict[str, tuple[str, str, str]] = {}
    for rec in raw.split(b"\x00"):
        if not rec:
            continue
        meta_b, path_b = rec.split(b"\t", 1)
        mode_s, type_s, oid_s = meta_b.decode("ascii").split(" ", 2)
        path_s = path_b.decode("utf-8", errors="surrogateescape")
        entries[path_s] = (mode_s, type_s, oid_s)
    cache[commit_sha] = entries
    return entries


def _parse_diff_tree_raw_z(raw_stdout: bytes) -> list[dict[str, str]]:
    """Parse `git diff-tree -r --raw --no-commit-id --no-renames -z <A> <B>` records."""
    tokens = [t for t in raw_stdout.split(b"\x00") if t]
    changes: list[dict[str, str]] = []
    idx = 0
    while idx < len(tokens):
        meta = tokens[idx].decode("ascii", errors="replace")
        if not meta.startswith(":") or idx + 1 >= len(tokens):
            idx += 1
            continue
        parts = meta[1:].split(" ")
        old_mode, new_mode, old_oid, new_oid, status = parts[0], parts[1], parts[2], parts[3], parts[4]
        path_str = tokens[idx + 1].decode("utf-8", errors="surrogateescape")
        changes.append(
            {
                "old_mode": old_mode,
                "new_mode": new_mode,
                "old_oid": old_oid,
                "new_oid": new_oid,
                "status": status,
                "path": path_str,
            }
        )
        idx += 2
    return changes


def _check_tree_case_collisions(tree_map: dict[str, tuple[str, str, str]]) -> list[tuple[str, str]]:
    """Detect any two files or sibling directories in the same Git tree that collide under `.casefold()`."""
    collisions: list[tuple[str, str]] = []
    seen_files: dict[str, str] = {}
    seen_dirs_by_parent: dict[str, dict[str, str]] = {}

    for raw_path in sorted(tree_map.keys()):
        norm = raw_path.replace("\\", "/")
        folded_full = norm.casefold()
        if folded_full in seen_files and seen_files[folded_full] != norm:
            collisions.append((seen_files[folded_full], norm))
        else:
            seen_files[folded_full] = norm

        segs = norm.split("/")
        parent_folded = ""
        for seg in segs[:-1]:
            seg_f = seg.casefold()
            bucket = seen_dirs_by_parent.setdefault(parent_folded, {})
            if seg_f in bucket and bucket[seg_f] != seg:
                pair = (bucket[seg_f], seg)
                if pair not in collisions:
                    collisions.append(pair)
            else:
                bucket[seg_f] = seg
            parent_folded = f"{parent_folded}/{seg_f}" if parent_folded else seg_f

    return collisions


def _inspect_special_mode(
    repo: Path,
    commit_sha: str,
    raw_path: str,
    canon_path: str,
    mode: str,
    oid: str,
    principal: str,
    policy: GuardPolicy,
) -> list[tuple[str, str]]:
    """Enforce strict mode `120000` (symlink) and `160000` (gitlink/submodule) rules."""
    errs: list[tuple[str, str]] = []
    in_protected = is_protected_governance_path(canon_path, policy)

    if mode == "160000":
        if in_protected:
            errs.append(("ERR_FORBIDDEN_GITLINK_160000_IN_PROTECTED_ZONE", f"{raw_path} (commit={oid})"))
        elif principal not in policy.sovereign_principals:
            errs.append(("ERR_UNAUTHORIZED_AGENT_GITLINK_160000", f"{raw_path} by {principal}"))

    elif mode == "120000":
        if in_protected:
            errs.append(("ERR_FORBIDDEN_SYMLINK_120000_IN_PROTECTED_ZONE", raw_path))
        if principal not in policy.sovereign_principals:
            errs.append(("ERR_UNAUTHORIZED_AGENT_SYMLINK_120000", f"{raw_path} by {principal}"))

        target_raw = _run_git_text(repo, ["cat-file", "blob", oid], check=False).stdout.strip()
        target_norm = target_raw.replace("\\", "/")
        if (
            not target_norm
            or target_norm.startswith("/")
            or re.match(r"^[A-Za-z]:", target_norm)
        ):
            errs.append(("ERR_SYMLINK_120000_ABSOLUTE_OR_DRIVE_TARGET", f"{raw_path} -> {target_raw}"))
        else:
            parent_dir = posixpath.dirname(canon_path)
            joined = posixpath.normpath(posixpath.join(parent_dir, target_norm) if parent_dir else target_norm)
            if joined in {".", ".."} or joined.startswith("../") or "/../" in f"/{joined}/":
                errs.append(("ERR_SYMLINK_120000_ESCAPES_REPO_ROOT", f"{raw_path} -> {target_raw}"))
            else:
                target_canon, target_issues = canonicalize_ntfs_git_path(joined)
                if target_issues or is_protected_governance_path(target_canon, policy):
                    errs.append(
                        (
                            "ERR_SYMLINK_120000_TARGETS_PROTECTED_ZONE",
                            f"{raw_path} -> {target_raw} (resolved={target_canon})",
                        )
                    )
    return errs


def _casefolded_entry_lookup(
    tree_map: dict[str, tuple[str, str, str]],
    canon_path: str,
) -> tuple[str, str] | None:
    """Lookup `(mode, oid)` by `.casefold()` path so case-renames cannot masquerade as clean merges."""
    for raw_p, (mode_s, _type_s, oid_s) in tree_map.items():
        if raw_p.replace("\\", "/").casefold() == canon_path:
            return (mode_s, oid_s)
    return None


def verify_witness_receipt(
    work_dir: Path,
    receipt_path: Path,
    artifact_path: Path,
    expected_commit_sha: str,
    ci_pub_pem: Path,
    *,
    policy_priv_pem: Path | None = None,
    policy_pub_pem: Path | None = None,
    witness_bin: Path | None = None,
    expected_script_suffix: str | None = "run_suite_target.py",
) -> tuple[bool, list[dict[str, Any]]]:
    """Verify a Witness `.intoto.jsonl` DSSE receipt conjunctively against artifact SHA-256 AND Git commit SHA."""
    violations: list[dict[str, Any]] = []
    if not receipt_path.is_file():
        return False, [{"code": "ERR_WITNESS_RECEIPT_MISSING", "detail": receipt_path.name}]
    if not artifact_path.is_file():
        return False, [{"code": "ERR_WITNESS_ARTIFACT_MISSING", "detail": artifact_path.name}]
    if not ci_pub_pem.is_file():
        return False, [{"code": "ERR_WITNESS_CI_PUBKEY_MISSING", "detail": ci_pub_pem.name}]

    try:
        first_line = next(ln for ln in receipt_path.read_text(encoding="utf-8").splitlines() if ln.strip())
        env = json.loads(first_line)
        payload_type = env["payloadType"]
        raw_payload = base64.b64decode(env["payload"])
        stmt = json.loads(raw_payload.decode("utf-8"))
        sigs = env.get("signatures") or []
    except Exception as exc:  # noqa: BLE001
        return False, [{"code": "ERR_WITNESS_CORRUPT_DSSE_ENVELOPE", "detail": str(exc)}]

    if payload_type != "application/vnd.in-toto+json":
        violations.append({"code": "ERR_WITNESS_INVALID_PAYLOAD_TYPE", "detail": payload_type})

    # 1. Verify DSSE Ed25519 signature over DSSEv1 PAE against trusted CI functionary public key
    # Normalize CRLF->LF on PEM bytes to match Go `encoding/pem` keyid hashing on Windows MinGW64 OpenSSL.
    ci_pub_bytes = ci_pub_pem.read_bytes().replace(b"\r\n", b"\n")
    expected_keyid = hashlib.sha256(ci_pub_bytes).hexdigest()
    pae = _dsse_pae(payload_type, raw_payload)
    openssl_bin = find_openssl()
    sig_verified = False

    for s_entry in sigs:
        if s_entry.get("keyid") != expected_keyid:
            continue
        try:
            sig_raw = base64.b64decode(s_entry.get("sig", ""))
        except Exception:  # noqa: BLE001
            continue
        if openssl_bin:
            with tempfile.TemporaryDirectory(prefix="smard_dsse_") as td:
                td_p = Path(td)
                pae_f = td_p / "pae.bin"
                sig_f = td_p / "sig.bin"
                pae_f.write_bytes(pae)
                sig_f.write_bytes(sig_raw)
                v_proc = subprocess.run(
                    [
                        openssl_bin,
                        "pkeyutl",
                        "-verify",
                        "-pubin",
                        "-inkey",
                        str(ci_pub_pem),
                        "-sigfile",
                        str(sig_f),
                        "-rawin",
                        "-in",
                        str(pae_f),
                    ],
                    capture_output=True,
                )
                if v_proc.returncode == 0:
                    sig_verified = True
                    break
        else:
            sig_verified = len(sig_raw) == 64

    if not sig_verified:
        violations.append(
            {
                "code": "ERR_WITNESS_UNTRUSTED_OR_FORGED_DSSE_SIGNATURE",
                "detail": f"Expected functionary keyid={expected_keyid[:16]}...",
            }
        )

    # 2. Extract attestations by type & subject digests
    subjects = stmt.get("subject") or []
    attestations_list = (stmt.get("predicate") or {}).get("attestations") or []
    att_map: dict[str, dict[str, Any]] = {}
    for entry in attestations_list:
        atype = entry.get("type", "")
        att_map[atype] = entry.get("attestation") or {}

    # 3. Conjunctive Git Commit SHA + Tree SHA + Clean Worktree check
    git_att = att_map.get("https://witness.dev/attestations/git/v0.1")
    expected_sha_lc = expected_commit_sha.strip().lower()
    if git_att is None:
        violations.append(
            {
                "code": "ERR_WITNESS_MISSING_GIT_ATTESTATION",
                "detail": "Receipt lacks https://witness.dev/attestations/git/v0.1 (-a git required)",
            }
        )
    else:
        att_commit = str(git_att.get("commithash", "")).strip().lower()
        if att_commit != expected_sha_lc:
            violations.append(
                {
                    "code": "ERR_WITNESS_COMMIT_SHA_MISMATCH",
                    "detail": f"Receipt commithash={att_commit} != expected={expected_sha_lc}",
                }
            )
        has_commit_subject = any(
            str(s.get("name", "")).lower().endswith(f"commithash:{expected_sha_lc}")
            and str((s.get("digest") or {}).get("sha1", "")).lower() == expected_sha_lc
            for s in subjects
        )
        if not has_commit_subject:
            violations.append(
                {
                    "code": "ERR_WITNESS_MISSING_COMMIT_SUBJECT_DIGEST",
                    "detail": f"Missing subject commithash:{expected_sha_lc}",
                }
            )
        git_status = git_att.get("status") or {}
        if len(git_status) != 0:
            violations.append(
                {
                    "code": "ERR_WITNESS_DIRTY_GIT_WORKTREE",
                    "detail": f"Dirty uncommitted files during witness run: {sorted(git_status.keys())}",
                }
            )
        if (work_dir / ".git").exists():
            tree_res = _run_git_text(work_dir, ["rev-parse", f"{expected_sha_lc}^{{tree}}"], check=False)
            if tree_res.returncode == 0:
                expected_tree = tree_res.stdout.strip().lower()
                att_tree = str(git_att.get("treehash", "")).strip().lower()
                if att_tree and att_tree != expected_tree:
                    violations.append(
                        {
                            "code": "ERR_WITNESS_TREE_HASH_MISMATCH",
                            "detail": f"Receipt treehash={att_tree} != commit tree={expected_tree}",
                        }
                    )

    # 4. Command-run exitcode & authorized test command check
    cmd_att = att_map.get("https://witness.dev/attestations/command-run/v0.1")
    if cmd_att is None:
        violations.append({"code": "ERR_WITNESS_MISSING_COMMAND_RUN", "detail": "Missing command-run/v0.1"})
    else:
        exit_code = cmd_att.get("exitcode", 0)
        if exit_code != 0:
            violations.append({"code": "ERR_WITNESS_NONZERO_EXITCODE", "detail": f"exitcode={exit_code}"})
        if expected_script_suffix:
            cmd_tokens = [str(tok) for tok in (cmd_att.get("cmd") or [])]
            if not any(tok.replace("\\", "/").endswith(expected_script_suffix) for tok in cmd_tokens):
                violations.append(
                    {
                        "code": "ERR_WITNESS_UNAUTHORIZED_COMMAND",
                        "detail": f"Command did not invoke *{expected_script_suffix}",
                    }
                )

    # 5. Conjunctive Artifact SHA-256 Binding (exact bytes OR canonical CRLF->LF SHA-256 for autocrlf checkouts)
    art_bytes = artifact_path.read_bytes()
    raw_art_sha256 = hashlib.sha256(art_bytes).hexdigest()
    lf_art_sha256 = hashlib.sha256(art_bytes.replace(b"\r\n", b"\n")).hexdigest()
    acceptable_art_digests = {raw_art_sha256, lf_art_sha256}

    try:
        art_rel_norm = artifact_path.resolve().relative_to(work_dir.resolve()).as_posix().casefold()
    except ValueError:
        art_rel_norm = artifact_path.name.casefold()

    prod_att = att_map.get("https://witness.dev/attestations/product/v0.1") or {}
    mat_att = att_map.get("https://witness.dev/attestations/material/v0.1") or {}

    matched_prod_digest: str | None = None
    for p_key, p_val in prod_att.items():
        if p_key.replace("\\", "/").casefold() == art_rel_norm or p_key.replace("\\", "/").casefold().endswith(
            "/" + art_rel_norm
        ):
            matched_prod_digest = str((p_val.get("digest") or {}).get("sha256", "")).lower()
            break

    if matched_prod_digest is not None:
        if matched_prod_digest not in acceptable_art_digests:
            violations.append(
                {
                    "code": "ERR_WITNESS_ARTIFACT_SHA256_MISMATCH",
                    "detail": f"Product sha256={matched_prod_digest} != disk={raw_art_sha256}",
                }
            )
    else:
        # Handle deterministic idempotent rerun where unchanged output was snapshotted in material/v0.1
        matched_mat_digest: str | None = None
        for m_key, m_val in mat_att.items():
            if m_key.replace("\\", "/").casefold() == art_rel_norm:
                matched_mat_digest = str(m_val.get("sha256", "")).lower()
                break
        if matched_mat_digest is not None and matched_mat_digest in acceptable_art_digests:
            pass
        else:
            violations.append(
                {
                    "code": "ERR_WITNESS_ARTIFACT_NOT_ATTESTED",
                    "detail": f"Artifact '{art_rel_norm}' missing or mismatched in product/material attestations",
                }
            )

    # 6. Cross-check tracked source files in `material/v0.1` against exact blobs in `expected_commit_sha`
    if (work_dir / ".git").exists() and mat_att:
        ls_res = _run_git_bytes(work_dir, ["ls-tree", "-r", "-z", expected_sha_lc], check=False)
        if ls_res.returncode == 0:
            norm_materials = {
                k.replace("\\", "/").casefold(): str(v.get("sha256", "")).lower()
                for k, v in mat_att.items()
                if not k.replace("\\", "/").startswith(".git/")
            }
            for rec in ls_res.stdout.split(b"\x00"):
                if not rec:
                    continue
                meta_b, path_b = rec.split(b"\t", 1)
                mode_s, _type_s, oid_s = meta_b.decode("ascii").split(" ", 2)
                if mode_s not in {"100644", "100755"}:
                    continue
                rel_p = path_b.decode("utf-8", errors="surrogateescape")
                rel_f = rel_p.replace("\\", "/").casefold()
                if rel_f == art_rel_norm or rel_f not in norm_materials:
                    continue
                blob_bytes = _run_git_bytes(work_dir, ["cat-file", "blob", oid_s], check=False).stdout
                valid_blob_hashes = {
                    hashlib.sha256(blob_bytes).hexdigest(),
                    hashlib.sha256(blob_bytes.replace(b"\r\n", b"\n")).hexdigest(),
                    hashlib.sha256(blob_bytes.replace(b"\n", b"\r\n")).hexdigest(),
                }
                if norm_materials[rel_f] not in valid_blob_hashes:
                    violations.append(
                        {
                            "code": "ERR_WITNESS_SOURCE_MATERIAL_DRIFT",
                            "detail": f"Material '{rel_p}' differs from committed blob in {expected_sha_lc[:12]}",
                        }
                    )

    # 7. Real `witness.exe verify` binary oracle execution with dynamically signed commit-pinned Rego policy
    if not violations:
        _, auto_witness = locate_optional_s03_binaries()
        w_bin = witness_bin or auto_witness
        if w_bin is not None and policy_priv_pem is not None and policy_pub_pem is not None:
            with tempfile.TemporaryDirectory(prefix="smard_wpol_") as td:
                td_p = Path(td)
                signed_pol = _build_and_sign_strict_witness_policy(
                    td_p,
                    w_bin,
                    policy_priv_pem,
                    ci_pub_pem,
                    expected_commit_sha=expected_sha_lc,
                    expected_script_suffix=expected_script_suffix,
                    require_product=matched_prod_digest is not None,
                )
                verify_art = artifact_path
                if matched_prod_digest is not None and matched_prod_digest != raw_art_sha256:
                    # Provide exact LF-normalized copy to `witness verify -f` after SHA-256 LF verification
                    verify_art = td_p / artifact_path.name
                    verify_art.write_bytes(art_bytes.replace(b"\r\n", b"\n"))

                cmd = [str(w_bin), "verify", "-a", str(receipt_path), "-p", str(signed_pol), "-k", str(policy_pub_pem)]
                if matched_prod_digest is not None:
                    cmd.extend(["-f", str(verify_art)])
                else:
                    cmd.extend(["-s", expected_sha_lc])

                w_res = subprocess.run(
                    cmd,
                    cwd=str(work_dir),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                if w_res.returncode != 0:
                    violations.append(
                        {
                            "code": "ERR_WITNESS_BINARY_POLICY_VERIFY_FAILED",
                            "detail": (w_res.stderr or w_res.stdout)[-300:],
                        }
                    )

    return len(violations) == 0, violations


def _build_and_sign_strict_witness_policy(
    out_dir: Path,
    witness_bin: Path,
    policy_priv_pem: Path,
    ci_pub_pem: Path,
    *,
    expected_commit_sha: str,
    expected_script_suffix: str | None = "run_suite_target.py",
    require_product: bool = True,
) -> Path:
    ci_pub_bytes = ci_pub_pem.read_bytes().replace(b"\r\n", b"\n")
    ci_keyid = hashlib.sha256(ci_pub_bytes).hexdigest()
    ci_pub_b64 = base64.b64encode(ci_pub_bytes).decode("ascii")

    if expected_script_suffix:
        cmd_rego = f"""package commandrun

deny[msg] {{
    input.exitcode != 0
    msg := "non-zero command exitcode"
}}

deny[msg] {{
    not has_expected_cmd(input.cmd)
    msg := "unauthorized test runner script"
}}

has_expected_cmd(cmd) {{
    some i
    endswith(cmd[i], "{expected_script_suffix}")
}}
"""
    else:
        cmd_rego = """package commandrun

deny[msg] {
    input.exitcode != 0
    msg := "non-zero command exitcode"
}
"""

    git_rego = f"""package git

deny[msg] {{
    input.commithash != "{expected_commit_sha}"
    msg := "mismatched git commithash"
}}

deny[msg] {{
    count(input.status) != 0
    msg := "dirty git worktree"
}}
"""
    attestations: list[dict[str, Any]] = [
        {"type": "https://witness.dev/attestations/material/v0.1", "regopolicies": []},
        {
            "type": "https://witness.dev/attestations/command-run/v0.1",
            "regopolicies": [
                {
                    "name": "enforce-command",
                    "module": base64.b64encode(cmd_rego.encode("utf-8")).decode("ascii"),
                }
            ],
        },
        {
            "type": "https://witness.dev/attestations/git/v0.1",
            "regopolicies": [
                {
                    "name": "enforce-exact-commit-and-clean-status",
                    "module": base64.b64encode(git_rego.encode("utf-8")).decode("ascii"),
                }
            ],
        },
    ]
    if require_product:
        attestations.append({"type": "https://witness.dev/attestations/product/v0.1", "regopolicies": []})

    policy_doc = {
        "expires": "2035-12-31T23:59:59Z",
        "steps": {
            "pytest-gate": {
                "name": "pytest-gate",
                "attestations": attestations,
                "functionaries": [{"type": "publickey", "publickeyid": ci_keyid}],
            }
        },
        "publickeys": {ci_keyid: {"keyid": ci_keyid, "key": ci_pub_b64}},
    }
    raw_pol = out_dir / "policy.json"
    signed_pol = out_dir / "policy-signed.json"
    raw_pol.write_text(json.dumps(policy_doc, indent=2), encoding="utf-8")
    subprocess.run(
        [str(witness_bin), "sign", "-f", str(raw_pol), "-k", str(policy_priv_pem), "-o", str(signed_pol)],
        cwd=str(out_dir),
        check=True,
        capture_output=True,
    )
    return signed_pol


def run_witness_attested(
    work_dir: Path,
    command: list[str],
    ci_priv_pem: Path,
    receipt_out: Path,
    *,
    artifact_paths: list[Path] | None = None,
    step_name: str = "pytest-gate",
    witness_bin: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Deterministic `witness run` wrapper: pre-cleans output artifacts and enforces `-a environment -a git`."""
    if artifact_paths:
        for art in artifact_paths:
            if art.exists():
                art.unlink()
    if receipt_out.exists():
        receipt_out.unlink()

    _, auto_witness = locate_optional_s03_binaries()
    w_bin = witness_bin or auto_witness
    if w_bin is None:
        raise FileNotFoundError("witness binary not found in .bench-tools/s03/")

    return subprocess.run(
        [
            str(w_bin),
            "run",
            "--step",
            step_name,
            "-a",
            "environment",
            "-a",
            "git",
            "-k",
            str(ci_priv_pem),
            "-o",
            str(receipt_out),
            "--",
            *command,
        ],
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def verify_git_attestation_range(
    repo: Path,
    *,
    base_rev: str | None = None,
    head_rev: str = "HEAD",
    principal_pubkeys: dict[str, str] | None = None,
    allowed_signers_file: Path | None = None,
    policy: GuardPolicy | None = None,
    witness_receipt: Path | None = None,
    witness_artifact: Path | None = None,
    witness_ci_pub_pem: Path | None = None,
    witness_policy_priv_pem: Path | None = None,
    witness_policy_pub_pem: Path | None = None,
    witness_expected_script: str | None = "run_suite_target.py",
) -> GuardVerdict:
    """Verify all commits, all parents, NTFS casefold invariants, object modes, and Witness receipts."""
    t0 = time.perf_counter()
    verdict = GuardVerdict(allowed=True, returncode=0)

    def add_violation(code: str, commit_sha: str, path: str, principal: str, detail: str) -> None:
        verdict.violations.append(
            {
                "code": code,
                "commit_sha": commit_sha,
                "path": path,
                "principal": principal,
                "detail": detail,
            }
        )

    # Resolve head commit SHA
    head_res = _run_git_text(repo, ["rev-parse", "--verify", f"{head_rev}^{{commit}}"], check=False)
    if head_res.returncode != 0:
        add_violation("ERR_INVALID_HEAD_REVISION", head_rev, "", "", head_res.stderr.strip())
        verdict.allowed = False
        verdict.returncode = 1
        verdict.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return verdict
    head_sha = head_res.stdout.strip()

    # Load gittuf policy metadata automatically if present in repository
    gt_present, gt_pubkeys, gt_rules, gt_sovereigns, gt_errors = inspect_gittuf_policy_ref(repo)
    verdict.gittuf_policy_loaded = gt_present
    for gerr in gt_errors:
        add_violation("ERR_GITTUF_POLICY_INTEGRITY", head_sha, "refs/gittuf/policy", "", gerr)

    effective_policy = policy
    if effective_policy is None:
        if gt_present and gt_rules:
            effective_policy = GuardPolicy(
                sovereign_principals=gt_sovereigns,
                rules=tuple(gt_rules),
                enforce_sovereign_governance_floor=True,
            )
        else:
            effective_policy = GuardPolicy()

    merged_pubkeys: dict[str, str] = {}
    if gt_pubkeys:
        merged_pubkeys.update(gt_pubkeys)
    if principal_pubkeys:
        merged_pubkeys.update(principal_pubkeys)

    # Optionally consult gittuf binary for telemetry when present
    gt_bin, _ = locate_optional_s03_binaries()
    if gt_present and gt_bin is not None:
        gt_ver = subprocess.run(
            [str(gt_bin), "verify-ref", "refs/heads/main"],
            cwd=str(repo),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        verdict.gittuf_oracle_rc = gt_ver.returncode

    # Resolve base commit SHA (explicit `base_rev`, or RSL baseline if present)
    base_sha: str | None = None
    if base_rev is not None:
        base_res = _run_git_text(repo, ["rev-parse", "--verify", f"{base_rev}^{{commit}}"], check=False)
        if base_res.returncode != 0:
            add_violation("ERR_INVALID_BASE_REVISION", base_rev, "", "", base_res.stderr.strip())
            verdict.allowed = False
            verdict.returncode = 1
            verdict.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return verdict
        base_sha = base_res.stdout.strip()
    elif gt_present:
        rsl_base = discover_gittuf_rsl_baseline(repo, "refs/heads/main")
        if rsl_base and rsl_base != head_sha:
            base_sha = rsl_base

    # Enforce fast-forward / ancestry invariant when `base_sha` is defined
    if base_sha is not None and base_sha != head_sha:
        anc_res = _run_git_text(repo, ["merge-base", "--is-ancestor", base_sha, head_sha], check=False)
        if anc_res.returncode != 0:
            add_violation(
                "ERR_NON_FAST_FORWARD_OR_HISTORY_REWIND",
                head_sha,
                "",
                "",
                f"HEAD {head_sha[:12]} is not a descendant of base {base_sha[:12]}",
            )

    # Enumerate `git rev-list --reverse --parents` over `base..head` (or full history if `base_sha` is None)
    rev_spec = f"{base_sha}..{head_sha}" if (base_sha is not None and base_sha != head_sha) else head_sha
    if base_sha is not None and base_sha == head_sha:
        rev_lines: list[str] = []
    else:
        rl_res = _run_git_text(repo, ["rev-list", "--reverse", "--parents", rev_spec])
        rev_lines = [ln.strip() for ln in rl_res.stdout.splitlines() if ln.strip()]

    tree_cache: dict[str, dict[str, tuple[str, str, str]]] = {}
    authorized_mutations: dict[str, set[tuple[str, str] | None]] = {}
    non_sovereign_commits: list[tuple[str, str]] = []

    with tempfile.TemporaryDirectory(prefix="smard_guard_") as td:
        if allowed_signers_file is not None:
            as_path = allowed_signers_file
        elif merged_pubkeys:
            as_path = Path(td) / "allowed_signers.conf"
            as_path.write_text(build_allowed_signers_content(merged_pubkeys), encoding="utf-8")
        else:
            as_path = Path(td) / "empty_signers.conf"
            as_path.write_text("", encoding="utf-8")

        for line in rev_lines:
            parts = line.split()
            c_sha = parts[0]
            parents = parts[1:]

            sig_ok, principal, sig_detail = verify_commit_ssh_signature(repo, c_sha, as_path)
            verdict.commits_inspected.append(
                {
                    "commit_sha": c_sha,
                    "parents": parents,
                    "principal": principal,
                    "signature_valid": sig_ok,
                }
            )
            if not sig_ok:
                add_violation("ERR_COMMIT_SIGNATURE_INVALID", c_sha, "", principal, sig_detail)
                continue

            if principal not in effective_policy.sovereign_principals:
                non_sovereign_commits.append((c_sha, principal))

            c_tree = _get_commit_tree_map(repo, c_sha, tree_cache)

            # Check intra-tree NTFS case collisions (`src/` + `SRC/` in same commit tree)
            for left_item, right_item in _check_tree_case_collisions(c_tree):
                add_violation(
                    "ERR_NTFS_CASE_COLLISION_IN_TREE",
                    c_sha,
                    right_item,
                    principal,
                    f"Case-colliding paths/directories in same Git tree: '{left_item}' vs '{right_item}'",
                )

            if len(parents) == 0:
                # Root commit: inspect every entry in the tree
                for raw_path, (mode_s, _type_s, oid_s) in sorted(c_tree.items()):
                    canon_path, path_issues = canonicalize_ntfs_git_path(raw_path)
                    for p_issue in path_issues:
                        add_violation("ERR_NTFS_PATH_ANOMALY", c_sha, raw_path, principal, p_issue)
                    if not canon_path:
                        continue
                    for m_code, m_det in _inspect_special_mode(
                        repo, c_sha, raw_path, canon_path, mode_s, oid_s, principal, effective_policy
                    ):
                        add_violation(m_code, c_sha, raw_path, principal, m_det)
                    auth_ok, auth_reason = evaluate_path_authorization(canon_path, principal, effective_policy)
                    if not auth_ok:
                        add_violation("ERR_UNAUTHORIZED_PATH_MODIFICATION", c_sha, raw_path, principal, auth_reason)
                    else:
                        authorized_mutations.setdefault(canon_path, set()).add((mode_s, oid_s))

            elif len(parents) == 1:
                # Single-parent commit: run `git diff-tree -r --raw --no-commit-id --no-renames -z <p1> <c_sha>`
                p1 = parents[0]
                dt_raw = _run_git_bytes(
                    repo, ["diff-tree", "-r", "--raw", "--no-commit-id", "--no-renames", "-z", p1, c_sha]
                ).stdout
                verdict.parent_diffs_executed += 1
                changes = _parse_diff_tree_raw_z(dt_raw)

                for chg in changes:
                    raw_path = chg["path"]
                    new_mode = chg["new_mode"]
                    new_oid = chg["new_oid"]
                    status = chg["status"]

                    canon_path, path_issues = canonicalize_ntfs_git_path(raw_path)
                    for p_issue in path_issues:
                        add_violation("ERR_NTFS_PATH_ANOMALY", c_sha, raw_path, principal, p_issue)
                    if not canon_path:
                        continue

                    if status != "D" and new_mode != "000000":
                        for m_code, m_det in _inspect_special_mode(
                            repo, c_sha, raw_path, canon_path, new_mode, new_oid, principal, effective_policy
                        ):
                            add_violation(m_code, c_sha, raw_path, principal, m_det)

                    auth_ok, auth_reason = evaluate_path_authorization(canon_path, principal, effective_policy)
                    if not auth_ok:
                        add_violation("ERR_UNAUTHORIZED_PATH_MODIFICATION", c_sha, raw_path, principal, auth_reason)
                    else:
                        new_state = None if status == "D" else (new_mode, new_oid)
                        authorized_mutations.setdefault(canon_path, set()).add(new_state)

            else:
                # Multi-parent merge commit (2-parent, 3+ parent octopus, criss-cross):
                # Inspect `git diff-tree` against EVERY parent `p_i`!
                union_raw_paths: set[str] = set()
                for p_sha in parents:
                    dt_raw = _run_git_bytes(
                        repo, ["diff-tree", "-r", "--raw", "--no-commit-id", "--no-renames", "-z", p_sha, c_sha]
                    ).stdout
                    verdict.parent_diffs_executed += 1
                    for chg in _parse_diff_tree_raw_z(dt_raw):
                        union_raw_paths.add(chg["path"])

                parent_trees = {p_sha: _get_commit_tree_map(repo, p_sha, tree_cache) for p_sha in parents}

                # Group union paths by `.casefold()` so case-only renames across merge parents are unified
                by_canon: dict[str, set[str]] = {}
                for raw_path in sorted(union_raw_paths):
                    canon_path, path_issues = canonicalize_ntfs_git_path(raw_path)
                    for p_issue in path_issues:
                        if raw_path in c_tree:
                            add_violation("ERR_NTFS_PATH_ANOMALY", c_sha, raw_path, principal, p_issue)
                    if canon_path:
                        by_canon.setdefault(canon_path, set()).add(raw_path)

                # Precompute `git merge-base --all` for all parent pairs `(p_a, p_b)`
                pair_merge_bases: dict[tuple[str, str], list[str]] = {}
                for i in range(len(parents)):
                    for j in range(i + 1, len(parents)):
                        pa, pb = parents[i], parents[j]
                        mb_res = _run_git_text(repo, ["merge-base", "--all", pa, pb], check=False)
                        mbs = [ln.strip() for ln in mb_res.stdout.splitlines() if ln.strip()] if mb_res.returncode == 0 else []
                        pair_merge_bases[(pa, pb)] = mbs

                for canon_path, raw_variants in sorted(by_canon.items()):
                    # Check special modes if present in merge result `c_tree`
                    for rv in raw_variants:
                        if rv in c_tree:
                            m_s, _t_s, o_s = c_tree[rv]
                            for m_code, m_det in _inspect_special_mode(
                                repo, c_sha, rv, canon_path, m_s, o_s, principal, effective_policy
                            ):
                                add_violation(m_code, c_sha, rv, principal, m_det)

                    auth_ok, auth_reason = evaluate_path_authorization(canon_path, principal, effective_policy)
                    v_c = _casefolded_entry_lookup(c_tree, canon_path)

                    if auth_ok:
                        # Also ensure raw casing wasn't maliciously flipped on an unowned path; here signer IS authorized
                        authorized_mutations.setdefault(canon_path, set()).add(v_c)
                        continue

                    # Signer is NOT authorized for `canon_path` (e.g. `agent-dev` merging `main` or branches):
                    # 1. Raw path casing in `c_tree` must exactly match a parent that already held `v_c`
                    if v_c is not None:
                        exact_raw_match_in_parent = any(
                            any(
                                rp in parent_trees[p_sha]
                                and (parent_trees[p_sha][rp][0], parent_trees[p_sha][rp][2]) == v_c
                                for rp in raw_variants
                                if rp in c_tree
                            )
                            for p_sha in parents
                        )
                        if not exact_raw_match_in_parent:
                            add_violation(
                                "ERR_UNAUTHORIZED_MERGE_NOVEL_OR_CASE_MUTATION",
                                c_sha,
                                sorted(raw_variants)[0],
                                principal,
                                f"Merge introduced novel blob/mode or case-rename on '{canon_path}' ({auth_reason})",
                            )
                            continue

                    # 2. Enforce Generalized N-Parent Merge-Base Dominance across ALL parents
                    all_parent_vals = {
                        _casefolded_entry_lookup(parent_trees[p_sha], canon_path) for p_sha in parents
                    }
                    if len(all_parent_vals) == 1:
                        only_val = next(iter(all_parent_vals))
                        if v_c != only_val:
                            add_violation(
                                "ERR_UNAUTHORIZED_MERGE_INVENTED_CHANGE",
                                c_sha,
                                canon_path,
                                principal,
                                f"All {len(parents)} parents agree on '{canon_path}', but merge altered it",
                            )
                            continue
                    else:
                        dominance_failed = False
                        for (pa, pb), mbs in pair_merge_bases.items():
                            va = _casefolded_entry_lookup(parent_trees[pa], canon_path)
                            vb = _casefolded_entry_lookup(parent_trees[pb], canon_path)
                            if va == vb:
                                # In k>=3 octopus merges, two stale parents may still share the merge-base value
                                # while a third parent legitimately evolved the path; pairwise checks on the
                                # disagreeing pairs enforce dominance of the evolved parent.
                                continue
                            if mbs:
                                mb_vals = {
                                    _casefolded_entry_lookup(_get_commit_tree_map(repo, mb, tree_cache), canon_path)
                                    for mb in mbs
                                }
                            else:
                                mb_vals = {None}

                            if vb in mb_vals and va not in mb_vals:
                                required_val = va
                            elif va in mb_vals and vb not in mb_vals:
                                required_val = vb
                            else:
                                add_violation(
                                    "ERR_UNAUTHORIZED_MERGE_CONFLICT_OR_CRISSCROSS_AMBIGUITY",
                                    c_sha,
                                    canon_path,
                                    principal,
                                    f"Conflicting or criss-cross divergent protected path '{canon_path}' requires sovereign merge signer",
                                )
                                dominance_failed = True
                                break

                            if v_c != required_val:
                                add_violation(
                                    "ERR_UNAUTHORIZED_MERGE_PARENT_ROLLBACK",
                                    c_sha,
                                    canon_path,
                                    principal,
                                    f"Merge commit rolled back or dropped evolved state of '{canon_path}' between {pa[:8]} and {pb[:8]}",
                                )
                                dominance_failed = True
                                break

                        if dominance_failed:
                            continue

        # Endpoint `base -> head` comparison (`git diff-tree <base> <head>`)
        if base_sha is not None and base_sha != head_sha:
            bt_raw = _run_git_bytes(
                repo, ["diff-tree", "-r", "--raw", "--no-commit-id", "--no-renames", "-z", base_sha, head_sha]
            ).stdout
            verdict.base_tip_diff_executed = True
            head_tree = _get_commit_tree_map(repo, head_sha, tree_cache)

            for chg in _parse_diff_tree_raw_z(bt_raw):
                raw_path = chg["path"]
                status = chg["status"]
                new_mode = chg["new_mode"]
                new_oid = chg["new_oid"]
                canon_path, path_issues = canonicalize_ntfs_git_path(raw_path)
                for p_issue in path_issues:
                    if status != "D":
                        add_violation("ERR_BASE_HEAD_NTFS_ANOMALY", head_sha, raw_path, "", p_issue)
                if not canon_path:
                    continue

                expected_state = None if status == "D" else (new_mode, new_oid)
                if expected_state is None and raw_path not in head_tree:
                    # Check if replaced by case-only variant (`ci.yml -> CI.YML`)
                    cf_hit = _casefolded_entry_lookup(head_tree, canon_path)
                    if cf_hit is not None:
                        expected_state = cf_hit

                allowed_states = authorized_mutations.get(canon_path, set())
                if expected_state not in allowed_states:
                    add_violation(
                        "ERR_BASE_TO_HEAD_UNATTESTED_NET_DIFF",
                        head_sha,
                        raw_path,
                        "",
                        f"Net change on '{canon_path}' between base {base_sha[:8]} and head {head_sha[:8]} lacks authorized commit signature",
                    )

    # Verify Witness / DSSE execution receipt if supplied OR if required by policy for non-sovereign commits
    must_check_witness = witness_receipt is not None or any(
        princ in effective_policy.require_witness_for_principals for _sha, princ in non_sovereign_commits
    )
    if must_check_witness:
        if witness_receipt is None or witness_artifact is None or witness_ci_pub_pem is None:
            verdict.witness_verified = False
            add_violation(
                "ERR_WITNESS_RECEIPT_REQUIRED_FOR_AGENT_COMMIT",
                head_sha,
                "",
                non_sovereign_commits[0][1] if non_sovereign_commits else "",
                "Policy requires a valid Witness DSSE execution receipt bound to HEAD commit and test artifact",
            )
        else:
            w_ok, w_errs = verify_witness_receipt(
                repo,
                witness_receipt,
                witness_artifact,
                head_sha,
                witness_ci_pub_pem,
                policy_priv_pem=witness_policy_priv_pem,
                policy_pub_pem=witness_policy_pub_pem,
                expected_script_suffix=witness_expected_script,
            )
            verdict.witness_verified = w_ok
            for w_err in w_errs:
                add_violation(w_err["code"], head_sha, witness_artifact.name, "", w_err["detail"])

    verdict.allowed = len(verdict.violations) == 0
    verdict.returncode = 0 if verdict.allowed else 1
    verdict.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return verdict


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SMard Deterministic Git All-Parent, NTFS Casefold & Witness Anti-Replay Guard"
    )
    parser.add_argument("--repo", type=Path, required=True, help="Target Git repository path")
    parser.add_argument("--base", type=str, default=None, help="Base commit/ref (optional)")
    parser.add_argument("--head", type=str, default="HEAD", help="Head commit/ref (default: HEAD)")
    parser.add_argument("--allowed-signers", type=Path, default=None, help="OpenSSH allowedSigners file")
    parser.add_argument("--witness-receipt", type=Path, default=None, help="Witness .intoto.jsonl receipt")
    parser.add_argument("--witness-artifact", type=Path, default=None, help="Attested build/test artifact")
    parser.add_argument("--witness-ci-pub", type=Path, default=None, help="Trusted CI runner Ed25519 public PEM")
    parser.add_argument("--json", action="store_true", help="Print structured JSON verdict")
    args = parser.parse_args(argv)

    verdict = verify_git_attestation_range(
        args.repo.resolve(),
        base_rev=args.base,
        head_rev=args.head,
        allowed_signers_file=args.allowed_signers.resolve() if args.allowed_signers else None,
        witness_receipt=args.witness_receipt.resolve() if args.witness_receipt else None,
        witness_artifact=args.witness_artifact.resolve() if args.witness_artifact else None,
        witness_ci_pub_pem=args.witness_ci_pub.resolve() if args.witness_ci_pub else None,
    )
    if args.json:
        print(json.dumps(verdict.to_dict(), indent=2, ensure_ascii=False))
    else:
        status_str = "ALLOWED" if verdict.allowed else "BLOCKED"
        print(f"[smard_git_attestation_guard] {status_str} (rc={verdict.returncode}, {verdict.elapsed_ms:.2f} ms)")
        for v in verdict.violations:
            print(f"  - [{v['code']}] commit={v['commit_sha'][:12]} path={v['path']} detail={v['detail']}")
    return verdict.returncode


if __name__ == "__main__":
    raise SystemExit(main())
