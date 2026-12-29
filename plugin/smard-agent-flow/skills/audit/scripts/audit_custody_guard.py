#!/usr/bin/env python3
"""PreToolUse write-path guard and dirty-tree SHA-256 snapshot helper for :audit."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Any

AUDITOR_AGENT_ID = 'smard-documentary-custody-auditor'
_WIN_REPARSE_ATTR = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x0400)
_DELIVERABLES_ROOT_NAME = 'agent-deliverables-to-sean'
_EDIT_TOOLS = frozenset({'edit_file', 'edit', 'multiedit', 'notebookedit', 'strreplacefile'})
_WRITE_TOOLS = frozenset({'write_file', 'write', 'writefile'})
_SHELL_TOOLS = frozenset({'run_command', 'bash', 'shell'})
_SAFE_REDIR_RE = re.compile(r'(?:\b2>&1\b|\b2>\s*/dev/null\b|>\s*/dev/null\b|\b2>\s*\$null\b|>\s*\$null\b)', re.I)
_MUTATING_SHELL_RE = re.compile(
    r'(?:>>|(?<![=<>!])>(?![=&])|\b(?:set-content|add-content|out-file|clear-content|remove-item|'
    r'move-item|copy-item|new-item|rename-item|touch|mkdir|rmdir|tee|rm|mv|cp)\b|'
    r'\bsed\s+-i\b|\bfind\b[^\r\n;|&]*\s-(?:delete|exec|ok|fprint|fprintf|fls)\b|'
    r'\bgit\s+(?:-\S+\s+)*(?:add|rm|mv|commit|reset|checkout|switch|restore|clean|push|merge|rebase|cherry-pick|stash|apply|tag)\b|'
    r'\.(?:write_text|write_bytes)\s*\(|\bopen\s*\([^)]*,\s*[\'"][wax+])',
    re.I,
)


def _is_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    return stat.S_ISLNK(st.st_mode) or bool(os.name == 'nt' and (getattr(st, 'st_file_attributes', 0) & _WIN_REPARSE_ATTR))


def _is_unc_or_device(raw: str) -> bool:
    norm = raw.lstrip().replace('/', '\\')
    return os.name == 'nt' and norm.startswith(('\\\\.\\', '\\??\\', '\\\\')) and not re.match(r'^\\\\\?\\[A-Za-z]:\\', norm)


def _has_symlink_ancestor(path: Path) -> bool:
    if not path.parts:
        return True
    cur = Path(path.parts[0])
    for seg in path.parts[1:]:
        cur = cur / seg
        if _is_reparse(cur):
            return True
    return False


def _configured_allowed_dirs() -> list[Path]:
    raw_items: list[str] = []
    if os.environ.get('SMARD_AUDIT_ALLOWED_DIRS', '').strip():
        raw_items.extend(os.environ['SMARD_AUDIT_ALLOWED_DIRS'].split(os.pathsep))
    if os.environ.get('SMARD_AUDIT_DELIVERABLES_DIR', '').strip():
        raw_items.append(os.environ['SMARD_AUDIT_DELIVERABLES_DIR'])
    return [Path(os.path.abspath(str(Path(c.strip()).expanduser()))) for c in raw_items if c.strip()]


def _is_allowed_report_path(raw_path: str) -> tuple[bool, str]:
    if not raw_path or not raw_path.strip() or '\x00' in raw_path:
        return False, 'empty or NUL target path'
    if _is_unc_or_device(raw_path):
        return False, 'UNC or device path rejected'
    raw_obj = Path(raw_path).expanduser()
    if '..' in raw_obj.parts:
        return False, 'parent traversal segment rejected'
    abs_obj = Path(os.path.abspath(str(raw_obj)))
    if _has_symlink_ancestor(abs_obj):
        return False, 'symlink or junction path rejected'
    resolved = abs_obj.resolve(strict=False)
    if resolved.suffix.lower() != '.md':
        return False, 'only .md audit report outputs are permitted'
    for base in _configured_allowed_dirs():
        if resolved != base and resolved.is_relative_to(base.resolve(strict=False)):
            return True, 'allowed configured deliverables/scratch dir'
    brain_root = (Path.home() / '.gemini' / 'antigravity' / 'brain').resolve(strict=False)
    if resolved.is_relative_to(brain_root):
        rel = resolved.relative_to(brain_root).parts
        if len(rel) >= 3 and rel[1].casefold() == 'scratch':
            return True, 'allowed session scratch directory'
    if len(resolved.parts) >= 3 and resolved.parts[1].casefold() == _DELIVERABLES_ROOT_NAME:
        return True, 'allowed root deliverables directory'
    return False, f'write outside scratch/deliverables blocked: {resolved.name}'


def _is_auditor_active(payload: dict[str, Any]) -> bool:
    if os.environ.get('SMARD_AUDIT_CUSTODY_ACTIVE', '').strip() == '1':
        return True
    keys = ('agent_type', 'agentType', 'agent_name', 'agentName', 'subagentType', 'subagent_name')
    return any(isinstance(payload.get(k), str) and payload[k].strip().casefold() == AUDITOR_AGENT_ID for k in keys)


def _extract_tool(payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    tc = payload.get('toolCall')
    if isinstance(tc, dict):
        return str(tc.get('name', '')).strip().lower(), tc.get('args') if isinstance(tc.get('args'), dict) else {}
    t_in = payload.get('tool_input')
    return str(payload.get('tool_name', payload.get('tool', ''))).strip().lower(), t_in if isinstance(t_in, dict) else {}


def evaluate_pre_tool_use(payload: dict[str, Any]) -> dict[str, str]:
    """Return Antigravity PreToolUse allow/deny verdict dict for *payload*."""
    if not _is_auditor_active(payload):
        return {'decision': 'allow'}
    tool, args = _extract_tool(payload)
    if tool in _EDIT_TOOLS:
        return {'decision': 'deny', 'reason': f'[audit-custody] {tool} is forbidden for SMard-Documentary-Custody-Auditor.'}
    if tool in _WRITE_TOOLS:
        ok, why = _is_allowed_report_path(str(args.get('Path') or args.get('file_path') or args.get('path') or ''))
        return {'decision': 'allow'} if ok else {'decision': 'deny', 'reason': f'[audit-custody] write blocked: {why}'}
    if tool in _SHELL_TOOLS:
        cleaned = _SAFE_REDIR_RE.sub(' ', str(args.get('CommandLine') or args.get('command') or ''))
        if _MUTATING_SHELL_RE.search(cleaned):
            return {'decision': 'deny', 'reason': '[audit-custody] mutating shell verb or redirection blocked during :audit.'}
    return {'decision': 'allow'}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def capture_repo_snapshot(repo_root: Path) -> dict[str, Any]:
    """Hash raw git status --porcelain -z plus every M/?? entry's raw bytes."""
    root = repo_root.resolve()
    raw = subprocess.run(
        ['git', '-C', str(root), '-c', 'core.quotePath=false', 'status', '--porcelain=v1', '-z', '-uall'],
        capture_output=True, check=True,
    ).stdout
    tokens, files, idx = raw.split(b'\x00'), {}, 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if len(entry) < 4:
            continue
        code, rel = entry[:2].decode('ascii', errors='replace'), entry[3:].decode('utf-8', errors='surrogateescape')
        paths = [rel]
        if ('R' in code or 'C' in code) and idx < len(tokens) and tokens[idx]:
            paths.append(tokens[idx].decode('utf-8', errors='surrogateescape'))
            idx += 1
        for rel_p in paths:
            full = root / rel_p
            if _is_reparse(full):
                files[rel_p] = f'SYMLINK:{_sha256_bytes(os.readlink(full).encode("utf-8", errors="surrogateescape"))}'
            elif full.is_file():
                files[rel_p] = _sha256_bytes(full.read_bytes())
            else:
                files[rel_p] = 'DIR' if full.is_dir() else 'MISSING'
    ordered = dict(sorted(files.items()))
    status_digest = _sha256_bytes(raw)
    combined = _sha256_bytes(json.dumps({'status': status_digest, 'files': ordered}, sort_keys=True).encode('utf-8'))
    return {'status_sha256': status_digest, 'files': ordered, 'combined_sha256': combined}


def compare_snapshots(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    diffs = ['status_sha256 changed'] if before.get('status_sha256') != after.get('status_sha256') else []
    bf, af = before.get('files', {}), after.get('files', {})
    return diffs + [f'{k}: {bf.get(k)} -> {af.get(k)}' for k in sorted(set(bf) | set(af)) if bf.get(k) != af.get(k)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Audit custody PreToolUse guard and dirty-tree snapshot tool.')
    parser.add_argument('--snapshot', metavar='REPO', help='Print SHA-256 dirty-tree snapshot JSON for REPO.')
    parser.add_argument('--compare', metavar='BEFORE_JSON', help='Compare --snapshot output against BEFORE_JSON file.')
    args = parser.parse_args(argv)
    if args.snapshot:
        snap = capture_repo_snapshot(Path(args.snapshot))
        if args.compare:
            diffs = compare_snapshots(json.loads(Path(args.compare).read_text(encoding='utf-8')), snap)
            print(json.dumps({'ok': not diffs, 'diffs': diffs, 'after': snap}, indent=2))
            return 0 if not diffs else 1
        print(json.dumps(snap, indent=2))
        return 0
    raw_in = sys.stdin.read()
    if not raw_in.strip():
        print(json.dumps({'decision': 'allow'}))
        return 0
    try:
        payload = json.loads(raw_in)
    except json.JSONDecodeError:
        verdict = {'decision': 'deny', 'reason': '[audit-custody] malformed PreToolUse JSON.'} if os.environ.get('SMARD_AUDIT_CUSTODY_ACTIVE') == '1' else {'decision': 'allow'}
        print(json.dumps(verdict))
        return 0
    print(json.dumps(evaluate_pre_tool_use(payload if isinstance(payload, dict) else {})))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
