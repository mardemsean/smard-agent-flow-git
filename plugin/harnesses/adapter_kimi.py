"""Kimi Code installation and SHA-256 verification adapter."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from harnesses.bundle_sync import (
    _build_synced_plugin_manifest,
    _check_resolved_skill_references_exist,
    _read_json_dict_strict,
    build_expected_agent_files,
    build_expected_skill_files,
    prune_owned_legacy_skills,
    sync_owned_method_tree,
    sync_owned_tree,
    verify_templates_v2,
    verify_tree_digests,
)
from harnesses.fs_safety import (
    CANONICAL_SKILLS,
    METHOD_COMPAT_ALIAS,
    METHOD_ROUTER_SKILL,
    PLUGIN_NAME,
    SourceBundle,
    _ensure_real_dir,
    _is_regular_file_nofollow,
    _lexists,
    assert_safe_path,
    atomic_write_json,
    sha256_bytes,
)

# ---------------------------------------------------------------------------
# Kimi Code
# ---------------------------------------------------------------------------

def install_kimi(
    bundle: SourceBundle,
    kimi_home: Path,
    *,
    dry_run: bool,
) -> dict[str, Any]:
    safe_home = assert_safe_path(kimi_home)
    plugin_root = safe_home / 'plugins' / PLUGIN_NAME
    method_root = plugin_root / 'method'
    agents_root = plugin_root / 'agents'
    skills_root = safe_home / 'skills'

    existing_manifest: dict[str, Any] | None = None
    manifest_path = plugin_root / 'plugin.json'
    if _lexists(manifest_path):
        try:
            existing_manifest = _read_json_dict_strict(manifest_path)
        except (ValueError, OSError):
            existing_manifest = None

    synced_manifest = _build_synced_plugin_manifest(bundle, existing=existing_manifest)
    if dry_run:
        manifest_changed = (existing_manifest != synced_manifest)
    else:
        _ensure_real_dir(plugin_root)
        manifest_changed = atomic_write_json(manifest_path, synced_manifest)

    method_stats = sync_owned_method_tree(method_root, bundle, dry_run=dry_run)
    agent_expected = build_expected_agent_files(
        bundle,
        plugin_root=plugin_root,
        method_root=method_root,
        skills_root=skills_root,
        harness='kimi',
    )
    agent_stats = sync_owned_tree(agents_root, agent_expected, dry_run=dry_run)

    prune_owned_legacy_skills(skills_root, owned_root=False, dry_run=dry_run)
    skill_stats: dict[str, dict[str, int]] = {}
    for skill in CANONICAL_SKILLS:
        expected = build_expected_skill_files(
            bundle,
            skill,
            plugin_root=plugin_root,
            method_root=method_root,
            skills_root=skills_root,
        )
        skill_stats[skill] = sync_owned_tree(skills_root / skill, expected, dry_run=dry_run)

    compat_expected = build_expected_skill_files(
        bundle,
        METHOD_ROUTER_SKILL,
        plugin_root=plugin_root,
        method_root=method_root,
        skills_root=skills_root,
        mirror_as=METHOD_COMPAT_ALIAS,
    )
    compat_stats = sync_owned_tree(skills_root / METHOD_COMPAT_ALIAS, compat_expected, dry_run=dry_run)

    return {
        'harness': 'kimi',
        'root': str(safe_home),
        'plugin_root': str(plugin_root),
        'version': bundle.version,
        'dry_run': dry_run,
        'manifest_changed': manifest_changed,
        'method': method_stats,
        'agents': agent_stats,
        'skills': skill_stats,
        'method_compat_alias': compat_stats,
    }


def verify_kimi(bundle: SourceBundle, kimi_home: Path) -> dict[str, Any]:
    safe_home = assert_safe_path(kimi_home)
    plugin_root = safe_home / 'plugins' / PLUGIN_NAME
    method_root = plugin_root / 'method'
    agents_root = plugin_root / 'agents'
    skills_root = safe_home / 'skills'
    errors: list[str] = []

    manifest_path = plugin_root / 'plugin.json'
    manifest_ok = False
    observed_version: str | None = None
    if not _is_regular_file_nofollow(manifest_path):
        errors.append(f'Missing Kimi plugin.json: {manifest_path}')
    else:
        try:
            manifest = _read_json_dict_strict(manifest_path)
            observed_version = manifest.get('version')
            if manifest.get('name') != PLUGIN_NAME:
                errors.append(f'Unexpected Kimi plugin.json name: {manifest.get("name")!r}')
            elif observed_version != bundle.version:
                errors.append(f'Kimi version mismatch: expected {bundle.version}, got {observed_version}')
            else:
                manifest_ok = True
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            errors.append(f'Invalid Kimi plugin.json: {exc}')

    method_check = verify_tree_digests(method_root, bundle.method_digests)
    templates_check = verify_templates_v2(method_root, bundle)

    expected_agents = {
        rel: sha256_bytes(data)
        for rel, data in build_expected_agent_files(
            bundle,
            plugin_root=plugin_root,
            method_root=method_root,
            skills_root=skills_root,
            harness='kimi',
        ).items()
    }
    agents_check = verify_tree_digests(agents_root, expected_agents, check_no_unresolved_md=True)

    forbidden_cross_harness = ('/.gemini/', '\\.gemini\\')
    skill_checks: dict[str, dict[str, Any]] = {}
    for skill in CANONICAL_SKILLS:
        expected = {
            rel: sha256_bytes(data)
            for rel, data in build_expected_skill_files(
                bundle,
                skill,
                plugin_root=plugin_root,
                method_root=method_root,
                skills_root=skills_root,
            ).items()
        }
        skill_checks[skill] = verify_tree_digests(
            skills_root / skill,
            expected,
            check_no_unresolved_md=True,
            forbidden_substrings=forbidden_cross_harness,
        )

    compat_expected = {
        rel: sha256_bytes(data)
        for rel, data in build_expected_skill_files(
            bundle,
            METHOD_ROUTER_SKILL,
            plugin_root=plugin_root,
            method_root=method_root,
            skills_root=skills_root,
            mirror_as=METHOD_COMPAT_ALIAS,
        ).items()
    }
    compat_check = verify_tree_digests(
        skills_root / METHOD_COMPAT_ALIAS,
        compat_expected,
        check_no_unresolved_md=True,
        forbidden_substrings=forbidden_cross_harness,
    )

    errors.extend(
        _check_resolved_skill_references_exist(
            skills_root,
            (*CANONICAL_SKILLS, METHOD_COMPAT_ALIAS),
            expected_root=safe_home,
        )
    )

    all_skills_ok = all(chk['ok'] for chk in skill_checks.values()) and compat_check['ok']
    ok = (
        manifest_ok
        and method_check['ok']
        and templates_check['ok']
        and agents_check['ok']
        and all_skills_ok
        and not errors
    )
    return {
        'harness': 'kimi',
        'ok': ok,
        'root': str(safe_home),
        'plugin_root': str(plugin_root),
        'version': observed_version,
        'expected_version': bundle.version,
        'manifest_ok': manifest_ok,
        'templates_v2_verified': templates_check['verified_count'],
        'templates_v2_expected': templates_check['expected_count'],
        'skills_verified': sum(1 for chk in skill_checks.values() if chk['ok']),
        'skills_expected': len(CANONICAL_SKILLS),
        'method_check': method_check,
        'templates_v2_check': templates_check,
        'agents_check': agents_check,
        'skills_checks': skill_checks,
        'method_compat_check': compat_check,
        'errors': errors,
    }
