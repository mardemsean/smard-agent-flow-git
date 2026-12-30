"""Canonical plugin bundle loading, placeholder rewriting, and tree SHA-256 verification."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
from typing import Any

from harnesses.agent_frontmatter import translate_agent_markdown
from harnesses.fs_safety import (
    CANONICAL_SKILLS, EXPECTED_TEMPLATES_V2_COUNT, LEGACY_RENAMED_SKILLS, METHOD_COMPAT_ALIAS,
    METHOD_CORE_DOCS, MUSE_SUPPORTED_MANIFEST_FIELDS, PLUGIN_NAME, SYNCED_MANIFEST_FIELDS,
    TEMPLATES_V2_REL, UNRESOLVED_PLACEHOLDERS, SecurityError, SourceBundle, SourceBundleError,
    _FRONTMATTER_RE, _SAFE_VERSION_RE, _UTF8_BOM, _ensure_real_dir, _is_real_dir_nofollow,
    _is_regular_file_nofollow, _lexists, assert_safe_path, atomic_write_bytes,
    is_reparse_or_symlink, read_regular_bytes, safe_remove_entry, sha256_bytes, sha256_file,
    strict_json_loads, walk_safe_files,
)

_KNOWN_LEGACY_SKILL_ENTRIES: frozenset[str] = frozenset(
    {'SKILL.md', 'assets', 'prompts', 'reference', 'scripts', 'tests'}
)
CANONICAL_TEMPLATES_V2: tuple[str, ...] = (
    '01-INTENT.md', '02-EXPLORATION.md', '03-WHY-AND-MISSION.md', '04-WHAT-PRESPEC.md',
    '05-REPOSITORY-CONSTITUTION.md', '06-AGENTS-GOVERNANCE.md', '07-CAPABILITIES-INTEGRATIONS.md',
    '08-UPSTREAM-MANIFEST.md', '09-SPEC-GOVERNOR.md', '10-REQUIREMENT-ZERO.md',
    '11-requirement-NNNN.md', '12-DOCUMENTARY-RATIFICATION.md', '13-PREFLIGHT.md',
    '14-ADR-MADR.md', '15-ADR-INDEX.md', '16-SPEC-NATIVE.md', '17-REQUIREMENT-GAP.md',
    '18-SPECS-TASKS-BRIDGE.md', '19-DETERMINISTIC-GUARDRAILS.md', '20-PULL-REQUEST-TEMPLATE.md',
    '21-LEARNING-DELIVERY.md', '22-CONFORMANCE-CHECKUP.md', '23-BUG-TRIAGE-LEDGER.md',
    '24-COORDINATE-SITUATION.md', '25-PASSAGE-HANDOFF.md',
    '26-RISK-RAID-CONSTRAINTS.md', '27-SUNSET-MIGRATION.md',
)
_ABS_BACKTICK_PATH_RE = re.compile(
    r'`((?:[A-Za-z]:[/\\]|/(?:Users|home|tmp|var|private|opt|etc|mnt|srv|root)/)[^`\r\n]+)`'
)


def _validate_rel_bundle_syntax(rel: str) -> Path:
    if not isinstance(rel, str) or not rel or '\x00' in rel or '\\' in rel or rel.startswith('/'):
        raise SecurityError(f'Invalid relative bundle path: {rel!r}')
    rel_obj = Path(rel)
    if rel_obj.is_absolute() or rel_obj.drive or any(p in {'', '.', '..'} for p in rel.split('/')):
        raise SecurityError(f'Unsafe relative bundle path rejected: {rel!r}')
    return rel_obj


def _resolve_contained_rel_path(safe_root: Path, rel: str) -> Path:
    rel_obj = _validate_rel_bundle_syntax(rel)
    target = assert_safe_path(safe_root / rel_obj)
    if target == safe_root or not target.is_relative_to(safe_root):
        raise SecurityError(f'Bundle path {target} escapes root {safe_root}')
    return target

def load_source_bundle(source_dir: Path, *, codex_installer: Path | None = None) -> SourceBundle:
    """Validate and index the canonical plugin source tree."""
    safe_src = assert_safe_path(source_dir)
    if not _is_real_dir_nofollow(safe_src):
        raise SourceBundleError(f'Canonical plugin source directory not found: {safe_src}')

    if not _is_real_dir_nofollow(safe_src / '.claude-plugin'):
        raise SourceBundleError(f'Canonical .claude-plugin directory missing or unsafe: {safe_src / ".claude-plugin"}')
    manifest_path = _resolve_contained_rel_path(safe_src, '.claude-plugin/plugin.json')
    if not _is_regular_file_nofollow(manifest_path):
        raise SourceBundleError(f'Canonical plugin manifest missing: {manifest_path}')
    raw_manifest = read_regular_bytes(manifest_path)
    if raw_manifest.startswith(_UTF8_BOM):
        raise SourceBundleError(f'Plugin manifest must not contain UTF-8 BOM: {manifest_path}')
    try:
        manifest = strict_json_loads(raw_manifest)
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        raise SourceBundleError(f'Invalid JSON in {manifest_path}: {exc}') from exc
    if not isinstance(manifest, dict):
        raise SourceBundleError(f'Plugin manifest must be a JSON object: {manifest_path}')
    if manifest.get('name') != PLUGIN_NAME:
        raise SourceBundleError(f'Unexpected plugin name {manifest.get("name")!r}; expected {PLUGIN_NAME!r}')
    version = manifest.get('version')
    if not isinstance(version, str) or not _SAFE_VERSION_RE.match(version):
        raise SourceBundleError(f'Invalid plugin version in manifest: {version!r}')
    if not isinstance(manifest.get('description'), str) or not manifest['description'].strip():
        raise SourceBundleError('Plugin manifest must include a non-empty description')

    method_dir = safe_src / 'method'
    if not _is_real_dir_nofollow(method_dir):
        raise SourceBundleError(f'Packaged method/ directory missing: {method_dir}')
    for core_doc in METHOD_CORE_DOCS:
        if not _is_regular_file_nofollow(method_dir / core_doc):
            raise SourceBundleError(f'Packaged method document missing: {method_dir / core_doc}')

    method_paths = walk_safe_files(method_dir)
    method_digests = {rel: sha256_file(path) for rel, path in method_paths.items()}

    templates_prefix = TEMPLATES_V2_REL.as_posix() + '/'
    templates_v2_digests: dict[str, str] = {}
    for rel, digest in method_digests.items():
        if rel.startswith(templates_prefix):
            tail = rel[len(templates_prefix):]
            if '/' not in tail and tail.lower().endswith('.md'):
                templates_v2_digests[rel] = digest
    expected_t2_set = {f'{templates_prefix}{fname}' for fname in CANONICAL_TEMPLATES_V2}
    if len(templates_v2_digests) != EXPECTED_TEMPLATES_V2_COUNT or set(templates_v2_digests) != expected_t2_set:
        missing_t2 = sorted(expected_t2_set - set(templates_v2_digests))
        extra_t2 = sorted(set(templates_v2_digests) - expected_t2_set)
        raise SourceBundleError(
            f'Canonical templates-v2 set mismatch under {TEMPLATES_V2_REL.as_posix()} '
            f'(found {len(templates_v2_digests)}, missing={missing_t2}, unexpected={extra_t2})'
        )

    skills_dir = safe_src / 'skills'
    if not _is_real_dir_nofollow(skills_dir):
        raise SourceBundleError(f'Canonical skills/ directory missing: {skills_dir}')
    skill_paths: dict[str, dict[str, Path]] = {}
    for skill in CANONICAL_SKILLS:
        sdir = skills_dir / skill
        if not _is_real_dir_nofollow(sdir):
            raise SourceBundleError(f'Canonical skill directory missing: {sdir}')
        sfiles = walk_safe_files(sdir)
        if 'SKILL.md' not in sfiles:
            raise SourceBundleError(f'Canonical skill SKILL.md missing: {sdir}')
        skill_md_bytes = read_regular_bytes(sfiles['SKILL.md'])
        if skill_md_bytes.startswith(_UTF8_BOM):
            raise SourceBundleError(f'Skill SKILL.md must not have UTF-8 BOM: {sfiles["SKILL.md"]}')
        try:
            skill_md_text = skill_md_bytes.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise SourceBundleError(f'Skill SKILL.md is not valid UTF-8: {sfiles["SKILL.md"]}') from exc
        fm_match = _FRONTMATTER_RE.match(skill_md_text)
        if not fm_match:
            raise SourceBundleError(f'Skill SKILL.md missing YAML frontmatter: {sfiles["SKILL.md"]}')
        name_match = re.search(r'(?m)^name:\s*(\S+)\s*$', fm_match.group(2))
        if not name_match or name_match.group(1) != skill:
            raise SourceBundleError(f'Skill frontmatter name mismatch in {sfiles["SKILL.md"]}')
        skill_paths[skill] = sfiles

    agents_dir = safe_src / 'agents'
    agent_paths = walk_safe_files(agents_dir) if _is_real_dir_nofollow(agents_dir) else {}

    resolved_codex_installer: Path | None = None
    if codex_installer is not None and _lexists(codex_installer):
        safe_codex = assert_safe_path(codex_installer)
        if _is_regular_file_nofollow(safe_codex):
            resolved_codex_installer = safe_codex

    return SourceBundle(
        safe_src, manifest, version, method_digests, method_paths,
        templates_v2_digests, skill_paths, agent_paths, resolved_codex_installer,
    )


def _posix_no_trailing_slash(path_obj: Path) -> str:
    s = path_obj.as_posix()
    if s == '/' or (len(s) == 3 and s[0].isalpha() and s[1:] == ':/'):
        return s
    return s.rstrip('/')


def rewrite_markdown_bytes(
    raw: bytes, *, plugin_root: Path, method_root: Path, skills_root: Path, rename_frontmatter_to: str | None = None,
) -> bytes:
    """Deterministically resolve plugin placeholders in a UTF-8 Markdown file."""
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise SourceBundleError('Markdown source is not valid UTF-8') from exc
    plugin_posix = _posix_no_trailing_slash(plugin_root)
    method_posix = _posix_no_trailing_slash(method_root)
    skills_posix = _posix_no_trailing_slash(skills_root)
    skills_slash = skills_posix if skills_posix.endswith('/') else f'{skills_posix}/'

    text = text.replace('${user_config.method_repo}', method_posix)
    text = re.sub(r'\$\{CLAUDE_PLUGIN_ROOT\}/method(?![A-Za-z0-9_.-])', lambda _m: method_posix, text)
    text = re.sub(r'\$\{CLAUDE_PLUGIN_ROOT\}/skills/', lambda _m: skills_slash, text)
    text = re.sub(r'\$\{CLAUDE_PLUGIN_ROOT\}/skills(?![A-Za-z0-9_.-])', lambda _m: skills_posix, text)
    text = text.replace('${CLAUDE_PLUGIN_ROOT}', plugin_posix)

    if rename_frontmatter_to is not None:
        fm_match = _FRONTMATTER_RE.match(text)
        if not fm_match:
            raise SourceBundleError('Cannot rename frontmatter: opening YAML block missing')
        fm_body, sub_count = re.subn(
            r'(?m)^(name:\s*)\S+[ \t]*(?=\r?$)',
            lambda m: f'{m.group(1)}{rename_frontmatter_to}',
            fm_match.group(2),
            count=1,
        )
        if sub_count != 1:
            raise SourceBundleError('Cannot rename frontmatter: name field missing or malformed')
        text = fm_match.group(1) + fm_body + fm_match.group(3) + text[fm_match.end():]

    for marker in UNRESOLVED_PLACEHOLDERS:
        if marker in text:
            raise ValueError(f'Unresolved placeholder remained after rewrite: {marker}')

    return text.encode('utf-8')


def build_expected_skill_files(
    bundle: SourceBundle, skill_name: str, *, plugin_root: Path, method_root: Path, skills_root: Path, mirror_as: str | None = None,
) -> dict[str, bytes]:
    """Compute exact expected file contents for an installed skill directory."""
    expected: dict[str, bytes] = {}
    for rel, src_path in bundle.skill_paths[skill_name].items():
        raw = read_regular_bytes(src_path)
        if rel.lower().endswith('.md'):
            rename_to = mirror_as if rel == 'SKILL.md' else None
            expected[rel] = rewrite_markdown_bytes(
                raw,
                plugin_root=plugin_root,
                method_root=method_root,
                skills_root=skills_root,
                rename_frontmatter_to=rename_to,
            )
        else:
            expected[rel] = raw
    return expected


def build_expected_agent_files(
    bundle: SourceBundle, *, plugin_root: Path, method_root: Path, skills_root: Path, harness: str = 'claude',
) -> dict[str, bytes]:
    """Compute exact expected file contents for installed agent definitions."""
    expected: dict[str, bytes] = {}
    for rel, src_path in bundle.agent_paths.items():
        raw = read_regular_bytes(src_path)
        if rel.lower().endswith('.md'):
            rewritten = rewrite_markdown_bytes(raw, plugin_root=plugin_root, method_root=method_root, skills_root=skills_root)
            expected[rel] = translate_agent_markdown(rewritten, harness=harness)
        else:
            expected[rel] = raw
    return expected


def _is_case_insensitive_fs(target_dir: Path) -> bool:
    if os.name == 'nt':
        return True
    probe = target_dir
    while not _is_real_dir_nofollow(probe) and probe.parent != probe:
        probe = probe.parent
    try:
        for cand in (*probe.iterdir(), probe):
            if cand.parent == cand:
                continue
            swapped = cand.name.swapcase()
            if swapped != cand.name:
                alt = cand.parent / swapped
                return _lexists(alt) and os.path.samefile(cand, alt)
    except OSError:
        pass
    return os.path.normcase('A') == 'a'


def sync_owned_tree(
    dest_dir: Path,
    expected_files: dict[str, bytes],
    *,
    dry_run: bool,
) -> dict[str, int]:
    """Synchronize *dest_dir* to match *expected_files* atomically; prune stale files inside *dest_dir*."""
    safe_dest = assert_safe_path(dest_dir)
    written = 0
    unchanged = 0
    removed = 0

    existing: dict[str, Path] = {}
    if _lexists(safe_dest):
        if not _is_real_dir_nofollow(safe_dest):
            raise SecurityError(f'Target directory is not a real directory: {safe_dest}')
        existing = walk_safe_files(safe_dest)

    fs_fold = str.casefold if _is_case_insensitive_fs(safe_dest) else str
    expected_rel_objs: dict[str, Path] = {}
    expected_by_casefold: dict[str, str] = {}
    expected_by_fsfold: dict[str, str] = {}
    for rel in expected_files:
        rel_obj = _validate_rel_bundle_syntax(rel)
        cf_key = rel.casefold()
        if cf_key in expected_by_casefold:
            raise SecurityError(f'Case-colliding expected bundle paths rejected: {rel!r} vs {expected_by_casefold[cf_key]!r}')
        expected_by_casefold[cf_key] = rel
        expected_by_fsfold[fs_fold(rel)] = rel
        expected_rel_objs[rel] = rel_obj

    expected_ancestors: dict[str, str] = {}
    for rel_obj in expected_rel_objs.values():
        parts = rel_obj.as_posix().split('/')
        for idx in range(1, len(parts)):
            anc_rel = '/'.join(parts[:idx])
            anc_cf = anc_rel.casefold()
            if anc_cf in expected_by_casefold:
                raise SecurityError(f'Expected bundle contains file/directory collision at {anc_rel!r}')
            prev_anc = expected_ancestors.get(anc_cf)
            if prev_anc is not None and prev_anc != anc_rel:
                raise SecurityError(f'Case-colliding expected ancestor dirs rejected: {anc_rel!r} vs {prev_anc!r}')
            expected_ancestors[anc_cf] = anc_rel

    stale_rels = sorted(old_rel for old_rel in existing if fs_fold(old_rel) not in expected_by_fsfold)
    for rel in stale_rels:
        removed += 1
        if not dry_run:
            safe_remove_entry(existing[rel], trusted_root=safe_dest)

    if not dry_run and _is_real_dir_nofollow(safe_dest):
        _prune_empty_subdirs(safe_dest)
        if fs_fold is str.casefold:
            for anc_rel in sorted(expected_ancestors.values(), key=lambda s: (s.count('/'), s)):
                anc_path = Path(anc_rel)
                parent_dir = safe_dest if str(anc_path.parent) == '.' else (safe_dest / anc_path.parent)
                if not _is_real_dir_nofollow(parent_dir):
                    continue
                want_name = anc_path.name
                for entry in list(parent_dir.iterdir()):
                    if fs_fold(entry.name) == fs_fold(want_name) and entry.name != want_name:
                        if not _is_real_dir_nofollow(entry):
                            raise SecurityError(f'Non-directory ancestor blocks canonical rename: {entry}')
                        tmp_hop = parent_dir / f'.__saf_case_{want_name}__'
                        if _lexists(tmp_hop):
                            raise SecurityError(f'Temporary case-rename hop already exists: {tmp_hop}')
                        entry.rename(tmp_hop)
                        tmp_hop.rename(parent_dir / want_name)
        existing = walk_safe_files(safe_dest)

    existing_by_fsfold: dict[str, tuple[str, Path]] = {
        fs_fold(old_rel): (old_rel, old_path)
        for old_rel, old_path in existing.items()
        if fs_fold(old_rel) in expected_by_fsfold
    }

    for rel, payload in expected_files.items():
        digest = sha256_bytes(payload)
        fold_key = fs_fold(rel)
        cand_path = safe_dest / expected_rel_objs[rel]
        if dry_run:
            if rel in existing and sha256_file(existing[rel]) == digest:
                unchanged += 1
            else:
                if _is_real_dir_nofollow(cand_path):
                    removed += 1
                written += 1
            continue

        if _is_real_dir_nofollow(cand_path):
            removed += 1
            safe_remove_entry(cand_path, trusted_root=safe_dest)
        target = _resolve_contained_rel_path(safe_dest, rel)
        if rel in existing and _is_regular_file_nofollow(existing[rel]) and sha256_file(existing[rel]) == digest:
            unchanged += 1
            continue
        old_match = existing_by_fsfold.get(fold_key)
        if old_match is not None and old_match[0] != rel and _lexists(old_match[1]):
            safe_remove_entry(old_match[1], trusted_root=safe_dest)
        if atomic_write_bytes(target, payload):
            written += 1
        else:
            unchanged += 1

    return {'written': written, 'unchanged': unchanged, 'removed': removed, 'total': len(expected_files)}


def sync_owned_method_tree(dest_dir: Path, bundle: SourceBundle, *, dry_run: bool) -> dict[str, int]:
    """Synchronize byte-identical canonical method/ files into *dest_dir*."""
    expected = {rel: read_regular_bytes(path) for rel, path in bundle.method_paths.items()}
    return sync_owned_tree(dest_dir, expected, dry_run=dry_run)


def _prune_empty_subdirs(root: Path) -> None:
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if _is_real_dir_nofollow(entry):
            _prune_empty_subdirs(entry)
            if not any(entry.iterdir()):
                entry.rmdir()


def verify_tree_digests(
    dest_dir: Path,
    expected_digests: dict[str, str],
    *,
    allow_extra: bool = False,
    check_no_unresolved_md: bool = False,
    forbidden_substrings: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Verify every expected file exists in *dest_dir* and matches exact SHA-256."""
    safe_dest = assert_safe_path(dest_dir)
    if not _is_real_dir_nofollow(safe_dest):
        return {
            'ok': False,
            'error': f'Missing or unsafe directory: {safe_dest}',
            'verified_count': 0,
            'expected_count': len(expected_digests),
            'missing': sorted(expected_digests),
            'mismatched': [],
            'extra': [],
            'unresolved_markers': [],
            'forbidden_matches': [],
        }

    actual_files = walk_safe_files(safe_dest)
    missing: list[str] = []
    mismatched: list[str] = []
    unresolved_markers: list[str] = []
    forbidden_matches: list[str] = []
    verified_count = 0

    for rel, expected_digest in expected_digests.items():
        actual = actual_files.get(rel)
        if actual is None:
            missing.append(rel)
            continue
        raw = read_regular_bytes(actual)
        if sha256_bytes(raw) != expected_digest:
            mismatched.append(rel)
            continue
        if rel.lower().endswith('.md') and (check_no_unresolved_md or forbidden_substrings):
            try:
                text = raw.decode('utf-8')
            except UnicodeDecodeError:
                mismatched.append(rel)
                continue
            if check_no_unresolved_md:
                for marker in UNRESOLVED_PLACEHOLDERS:
                    if marker in text:
                        unresolved_markers.append(f'{rel}: {marker}')
            for token in forbidden_substrings:
                if token in text:
                    forbidden_matches.append(f'{rel}: {token}')
        verified_count += 1

    extra = sorted(set(actual_files) - set(expected_digests))
    ok = (
        not missing
        and not mismatched
        and not unresolved_markers
        and not forbidden_matches
        and (allow_extra or not extra)
    )
    return {
        'ok': ok,
        'verified_count': verified_count,
        'expected_count': len(expected_digests),
        'missing': missing,
        'mismatched': mismatched,
        'extra': extra,
        'unresolved_markers': unresolved_markers,
        'forbidden_matches': forbidden_matches,
    }


def verify_templates_v2(method_dir: Path, bundle: SourceBundle) -> dict[str, Any]:
    """Verify SHA-256 of all 27 canonical templates-v2 Markdown files inside *method_dir*."""
    safe_method = assert_safe_path(method_dir)
    missing: list[str] = []
    mismatched: list[str] = []
    verified = 0
    for rel, expected_digest in bundle.templates_v2_digests.items():
        try:
            target = _resolve_contained_rel_path(safe_method, rel)
        except SecurityError:
            missing.append(rel)
            continue
        if not _is_regular_file_nofollow(target):
            missing.append(rel)
            continue
        if sha256_file(target) != expected_digest:
            mismatched.append(rel)
            continue
        verified += 1
    return {
        'ok': verified == EXPECTED_TEMPLATES_V2_COUNT and not missing and not mismatched,
        'verified_count': verified,
        'expected_count': EXPECTED_TEMPLATES_V2_COUNT,
        'missing': missing,
        'mismatched': mismatched,
    }


def _read_json_dict_strict(path: Path) -> dict[str, Any]:
    raw = read_regular_bytes(path)
    if raw.startswith(_UTF8_BOM):
        raise ValueError(f'JSON file must not have UTF-8 BOM: {path}')
    parsed = strict_json_loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError(f'Expected JSON object in {path}')
    return parsed


def _build_synced_plugin_manifest(
    bundle: SourceBundle,
    *,
    existing: dict[str, Any] | None = None,
    include_disabled: bool = False,
) -> dict[str, Any]:
    payload: dict[str, Any] = dict(existing) if existing else {}
    for key in SYNCED_MANIFEST_FIELDS:
        if key in bundle.manifest:
            payload[key] = bundle.manifest[key]
        else:
            payload.pop(key, None)
    if include_disabled:
        payload['disabled'] = bool(payload.get('disabled', False))
    return payload


def _build_muse_manifest(bundle: SourceBundle) -> dict[str, Any]:
    return {key: bundle.manifest[key] for key in MUSE_SUPPORTED_MANIFEST_FIELDS if key in bundle.manifest}


def _check_resolved_skill_references_exist(
    skills_dir: Path, skill_names: tuple[str, ...], *, expected_root: Path,
) -> list[str]:
    """Confirm resolved absolute method/skill paths referenced in SKILL.md files exist inside expected_root."""
    errors: list[str] = []
    safe_skills_dir = assert_safe_path(skills_dir)
    safe_expected_root = assert_safe_path(expected_root)
    allowed_names = frozenset((*CANONICAL_SKILLS, METHOD_COMPAT_ALIAS))
    root_posix = _posix_no_trailing_slash(safe_expected_root)
    root_prefix = root_posix if root_posix.endswith('/') else f'{root_posix}/'
    escaped_prefix = re.escape(root_prefix)
    ref_re = re.compile(rf'`({escaped_prefix}[^`]+)`')
    for name in skill_names:
        if name not in allowed_names:
            errors.append(f'Unapproved skill selector rejected: {name!r}')
            continue
        skill_md = _resolve_contained_rel_path(safe_skills_dir, f'{name}/SKILL.md')
        if not _is_regular_file_nofollow(skill_md):
            errors.append(f'Missing SKILL.md for reference check: {skill_md}')
            continue
        try:
            text = read_regular_bytes(skill_md).decode('utf-8')
        except UnicodeDecodeError:
            errors.append(f'{name}/SKILL.md is not valid UTF-8: {skill_md}')
            continue
        candidate_refs = {m.group(1) for m in ref_re.finditer(text)}
        for ext_m in _ABS_BACKTICK_PATH_RE.finditer(text):
            token = ext_m.group(1).strip()
            if token and not re.search(r'\s--?[A-Za-z]', token):
                candidate_refs.add(token)
        for raw_ref in sorted(candidate_refs):
            try:
                safe_ref = assert_safe_path(Path(raw_ref))
            except SecurityError as exc:
                errors.append(f'{name}/SKILL.md references unsafe path {raw_ref}: {exc}')
                continue
            if safe_ref != safe_expected_root and not safe_ref.is_relative_to(safe_expected_root):
                errors.append(f'{name}/SKILL.md reference escapes expected root: {raw_ref}')
                continue
            if not _lexists(safe_ref) or is_reparse_or_symlink(safe_ref):
                errors.append(f'{name}/SKILL.md references non-existent or symlinked path: {raw_ref}')
    return errors

def prune_owned_legacy_skills(skills_root: Path, *, owned_root: bool, dry_run: bool) -> list[str]:
    """Remove obsolete <= v0.7.0 renamed smard-agent-flow skill dirs without touching third-party skills."""
    safe_skills = assert_safe_path(skills_root)
    if not _is_real_dir_nofollow(safe_skills):
        return []
    pruned: list[str] = []
    for legacy_name in LEGACY_RENAMED_SKILLS:
        cand = safe_skills / legacy_name
        if not _lexists(cand) or not _is_real_dir_nofollow(cand):
            continue
        is_ours = owned_root
        if not is_ours:
            top_names = {entry.name for entry in cand.iterdir()}
            sk_md = cand / 'SKILL.md'
            if top_names.issubset(_KNOWN_LEGACY_SKILL_ENTRIES) and _is_regular_file_nofollow(sk_md):
                try:
                    txt = read_regular_bytes(sk_md).decode('utf-8')
                except UnicodeDecodeError:
                    txt = ''
                fm_m = _FRONTMATTER_RE.match(txt)
                name_m = re.search(r'(?m)^name:\s*(\S+)\s*$', fm_m.group(2)) if fm_m else None
                has_plugin_sig = (
                    f'# /smard-agent-flow:{legacy_name}' in txt
                    or '/smard-agent-flow-runtime/method' in txt
                    or '/plugins/smard-agent-flow/method' in txt
                    or '${CLAUDE_PLUGIN_ROOT}/method' in txt
                )
                if name_m is not None and name_m.group(1) == legacy_name and has_plugin_sig:
                    is_ours = True
        if is_ours:
            pruned.append(legacy_name)
            if not dry_run:
                safe_remove_entry(cand, trusted_root=safe_skills)
    return pruned

