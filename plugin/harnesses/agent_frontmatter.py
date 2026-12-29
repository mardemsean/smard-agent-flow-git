"""Translate canonical agent Markdown frontmatter across supported harnesses."""
from __future__ import annotations

import json
from pathlib import Path
import re
import sys
from typing import Any

from harnesses.fs_safety import _FRONTMATTER_RE, SourceBundleError

SUPPORTED_AGENT_HARNESSES: tuple[str, ...] = ('claude', 'antigravity', 'codex', 'kimi')

_CLAUDE_TO_AGY_TOOLS: dict[str, tuple[str, ...]] = {
    'Read': ('read_file',),
    'Glob': ('read_file',),
    'Grep': ('read_file',),
    'Edit': ('edit_file',),
    'MultiEdit': ('edit_file',),
    'NotebookEdit': ('edit_file',),
    'Write': ('write_file',),
    'Bash': ('run_command', 'manage_task'),
    'WebSearch': ('search_web',),
    'WebFetch': ('search_web',),
    'AskUserQuestion': ('ask_question',),
}

_CLAUDE_TO_CODEX_TOOLS: dict[str, tuple[str, ...]] = {
    'Read': ('read',),
    'Glob': ('search',),
    'Grep': ('search',),
    'Edit': ('edit',),
    'MultiEdit': ('edit',),
    'NotebookEdit': ('edit',),
    'Write': ('write',),
    'Bash': ('shell',),
    'WebSearch': ('web_search',),
    'WebFetch': ('web_search',),
    'AskUserQuestion': ('ask_user',),
}

_CLAUDE_TO_KIMI_TOOLS: dict[str, tuple[str, ...]] = {
    'Read': ('ReadFile',),
    'Glob': ('Glob',),
    'Grep': ('Grep',),
    'Edit': ('StrReplaceFile',),
    'MultiEdit': ('StrReplaceFile',),
    'NotebookEdit': ('StrReplaceFile',),
    'Write': ('WriteFile',),
    'Bash': ('Shell',),
    'WebSearch': ('SearchWeb',),
    'WebFetch': ('FetchURL',),
    'AskUserQuestion': ('AskUserQuestion',),
}

_REVERSE_ALIASES: dict[str, str] = {
    'read_file': 'Read',
    'edit_file': 'Edit',
    'write_file': 'Write',
    'run_command': 'Bash',
    'search_web': 'WebSearch',
    'ask_question': 'AskUserQuestion',
}


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _unquote_scalar(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            decoded = json.loads(val)
            if isinstance(decoded, str):
                return decoded
        except json.JSONDecodeError:
            return val[1:-1]
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    return val


def _parse_frontmatter(fm_text: str) -> dict[str, Any]:
    data: dict[str, Any] = {}
    lines = fm_text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            idx += 1
            continue
        match = re.match(r'^([A-Za-z_][A-Za-z0-9_-]*):(.*)$', line)
        if not match:
            idx += 1
            continue
        key, rest = match.group(1), match.group(2).strip()
        if not rest:
            items: list[str] = []
            idx += 1
            while idx < len(lines):
                sub = lines[idx]
                item_m = re.match(r'^\s+-\s+(.*)$', sub)
                if item_m:
                    items.append(_unquote_scalar(item_m.group(1)))
                    idx += 1
                elif not sub.strip():
                    idx += 1
                else:
                    break
            data[key] = items
            continue
        if rest.startswith('[') and rest.endswith(']'):
            try:
                parsed = json.loads(rest)
                if isinstance(parsed, list):
                    data[key] = [str(x) for x in parsed]
                    idx += 1
                    continue
            except json.JSONDecodeError:
                pass
            inner = rest[1:-1].strip()
            data[key] = [_unquote_scalar(p) for p in inner.split(',') if p.strip()] if inner else []
        else:
            data[key] = _unquote_scalar(rest)
        idx += 1
    return data


def _map_tools(source_tools: list[str], mapping: dict[str, tuple[str, ...]], *, append: tuple[str, ...] = ()) -> list[str]:
    mapped: list[str] = []
    for tool in source_tools:
        canonical = _REVERSE_ALIASES.get(tool, tool)
        if canonical in mapping:
            mapped.extend(mapping[canonical])
    mapped.extend(append)
    return _dedupe(mapped)


def _yaml_scalar(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def translate_agent_markdown(raw: bytes, *, harness: str) -> bytes:
    """Adapt an agent Markdown file's YAML frontmatter for *harness* without altering its body."""
    if harness not in SUPPORTED_AGENT_HARNESSES:
        raise ValueError(f'Unsupported agent harness: {harness!r}')
    if harness == 'claude':
        return raw

    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise SourceBundleError('Agent Markdown source is not valid UTF-8') from exc

    fm_match = _FRONTMATTER_RE.match(text)
    if not fm_match:
        return raw

    newline = '\r\n' if '\r\n' in fm_match.group(1) else '\n'
    meta = _parse_frontmatter(fm_match.group(2))
    body = text[fm_match.end():]
    raw_tools = meta.get('tools')
    source_tools = [str(t) for t in raw_tools] if isinstance(raw_tools, list) else []

    out_lines: list[str] = []
    if 'name' in meta:
        out_lines.append(f'name: {meta["name"]}')
    if 'description' in meta:
        out_lines.append(f'description: {_yaml_scalar(str(meta["description"]))}')

    if harness == 'antigravity':
        agy_tools = _map_tools(source_tools, _CLAUDE_TO_AGY_TOOLS, append=('send_message',))
        out_lines.extend([
            'mainAgent: true',
            'subagent: true',
            'inheritCustomizations: true',
            'inheritMcp: true',
        ])
        if 'run_command' in agy_tools:
            out_lines.append('commandExecutionPolicy: auto')
        out_lines.append('tools:')
        for tool in agy_tools:
            out_lines.append(f'  - {tool}')
    elif harness == 'codex':
        codex_tools = _map_tools(source_tools, _CLAUDE_TO_CODEX_TOOLS)
        out_lines.append('model: inherit')
        if codex_tools:
            out_lines.append('tools: ' + json.dumps(codex_tools, ensure_ascii=False))
    elif harness == 'kimi':
        kimi_tools = _map_tools(source_tools, _CLAUDE_TO_KIMI_TOOLS)
        if kimi_tools:
            out_lines.append('tools: ' + json.dumps(kimi_tools, ensure_ascii=False))

    closing = '---' + (newline if fm_match.group(3).endswith(('\n', '\r')) else '')
    rebuilt = f'---{newline}' + newline.join(out_lines) + f'{newline}{closing}{body}'
    return rebuilt.encode('utf-8')


def build_antigravity_hooks_config(skills_root: Path) -> dict[str, Any]:
    """Build deterministic Antigravity hooks.json config for the :audit PreToolUse custody guard."""
    py_exe = str(Path(sys.executable).resolve())
    guard_script = (skills_root / 'audit' / 'scripts' / 'audit_custody_guard.py').as_posix()
    return {
        'smard-agent-flow-audit-custody': {
            'enabled': True,
            'PreToolUse': [
                {
                    'matcher': 'write_file|edit_file|run_command',
                    'hooks': [
                        {
                            'type': 'command',
                            'command': f'"{py_exe}" -I -B "{guard_script}"',
                            'timeout': 5,
                        }
                    ],
                }
            ],
        }
    }
