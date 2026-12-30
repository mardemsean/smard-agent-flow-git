"""Antigravity and Codex installation and SHA-256 verification adapters."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
from typing import Any

from harnesses.agent_frontmatter import build_antigravity_hooks_config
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
    RuntimeDeps,
    SourceBundle,
    SourceBundleError,
    _ensure_real_dir,
    _is_regular_file_nofollow,
    _lexists,
    assert_safe_path,
    atomic_write_json,
    sha256_bytes,
    strict_json_loads,
)

_CODEX_SAFE_ENV_KEYS: frozenset[str] = frozenset(
    {
        'PATH', 'PATHEXT', 'SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC',
        'TEMP', 'TMP', 'TMPDIR', 'HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA',
        'PROGRAMDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'COMMONPROGRAMFILES',
        'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME', 'XDG_CACHE_HOME',
        'LANG', 'LC_ALL', 'LC_CTYPE', 'TERM', 'PYTHONUTF8', 'PYTHONIOENCODING',
        'SSL_CERT_FILE', 'SSL_CERT_DIR', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE',
    }
)

# ---------------------------------------------------------------------------
# Antigravity
# ---------------------------------------------------------------------------

def install_antigravity(
    bundle: SourceBundle,
    agy_root: Path,
    *,
    dry_run: bool,
) -> dict[str, Any]:
    safe_root = assert_safe_path(agy_root)
    method_root = safe_root / 'method'
    agents_root = safe_root / 'agents'
    skills_root = safe_root / 'skills'

    existing_manifest: dict[str, Any] | None = None
    manifest_path = safe_root / 'plugin.json'
    if _lexists(manifest_path):
        try:
            existing_manifest = _read_json_dict_strict(manifest_path)
        except (ValueError, OSError, json.JSONDecodeError):
            existing_manifest = None

    synced_manifest = _build_synced_plugin_manifest(
        bundle,
        existing=existing_manifest,
        include_disabled=True,
    )
    if dry_run:
        manifest_changed = (existing_manifest != synced_manifest)
    else:
        _ensure_real_dir(safe_root)
        manifest_changed = atomic_write_json(manifest_path, synced_manifest)

    method_stats = sync_owned_method_tree(method_root, bundle, dry_run=dry_run)
    agent_expected = build_expected_agent_files(
        bundle,
        plugin_root=safe_root,
        method_root=method_root,
        skills_root=skills_root,
        harness='antigravity',
    )
    agent_stats = sync_owned_tree(agents_root, agent_expected, dry_run=dry_run)

    prune_owned_legacy_skills(skills_root, owned_root=True, dry_run=dry_run)
    skill_stats: dict[str, dict[str, int]] = {}
    for skill in CANONICAL_SKILLS:
        expected = build_expected_skill_files(
            bundle,
            skill,
            plugin_root=safe_root,
            method_root=method_root,
            skills_root=skills_root,
        )
        skill_stats[skill] = sync_owned_tree(skills_root / skill, expected, dry_run=dry_run)

    compat_expected = build_expected_skill_files(
        bundle,
        METHOD_ROUTER_SKILL,
        plugin_root=safe_root,
        method_root=method_root,
        skills_root=skills_root,
        mirror_as=METHOD_COMPAT_ALIAS,
    )
    compat_stats = sync_owned_tree(skills_root / METHOD_COMPAT_ALIAS, compat_expected, dry_run=dry_run)

    hooks_path = safe_root / 'hooks.json'
    expected_hooks = build_antigravity_hooks_config(skills_root)
    if dry_run:
        hooks_changed = True
        if _is_regular_file_nofollow(hooks_path):
            try:
                hooks_changed = (_read_json_dict_strict(hooks_path) != expected_hooks)
            except (ValueError, OSError, json.JSONDecodeError):
                hooks_changed = True
    else:
        hooks_changed = atomic_write_json(hooks_path, expected_hooks)

    return {
        'harness': 'antigravity',
        'root': str(safe_root),
        'version': bundle.version,
        'dry_run': dry_run,
        'manifest_changed': manifest_changed,
        'hooks_changed': hooks_changed,
        'method': method_stats,
        'agents': agent_stats,
        'skills': skill_stats,
        'method_compat_alias': compat_stats,
    }


def verify_antigravity(bundle: SourceBundle, agy_root: Path) -> dict[str, Any]:
    safe_root = assert_safe_path(agy_root)
    method_root = safe_root / 'method'
    agents_root = safe_root / 'agents'
    skills_root = safe_root / 'skills'
    errors: list[str] = []

    manifest_path = safe_root / 'plugin.json'
    manifest_ok = False
    observed_version: str | None = None
    if not _is_regular_file_nofollow(manifest_path):
        errors.append(f'Missing Antigravity plugin.json: {manifest_path}')
    else:
        try:
            manifest = _read_json_dict_strict(manifest_path)
            observed_version = manifest.get('version')
            if manifest.get('name') != PLUGIN_NAME:
                errors.append(f'Unexpected plugin.json name: {manifest.get("name")!r}')
            elif observed_version != bundle.version:
                errors.append(f'Version mismatch: expected {bundle.version}, got {observed_version}')
            else:
                manifest_ok = True
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            errors.append(f'Invalid Antigravity plugin.json: {exc}')

    method_check = verify_tree_digests(method_root, bundle.method_digests)
    templates_check = verify_templates_v2(method_root, bundle)

    expected_agents = {
        rel: sha256_bytes(data)
        for rel, data in build_expected_agent_files(
            bundle,
            plugin_root=safe_root,
            method_root=method_root,
            skills_root=skills_root,
            harness='antigravity',
        ).items()
    }
    agents_check = verify_tree_digests(agents_root, expected_agents, check_no_unresolved_md=True)

    skill_checks: dict[str, dict[str, Any]] = {}
    for skill in CANONICAL_SKILLS:
        expected = {
            rel: sha256_bytes(data)
            for rel, data in build_expected_skill_files(
                bundle,
                skill,
                plugin_root=safe_root,
                method_root=method_root,
                skills_root=skills_root,
            ).items()
        }
        skill_checks[skill] = verify_tree_digests(skills_root / skill, expected, check_no_unresolved_md=True)

    compat_expected = {
        rel: sha256_bytes(data)
        for rel, data in build_expected_skill_files(
            bundle,
            METHOD_ROUTER_SKILL,
            plugin_root=safe_root,
            method_root=method_root,
            skills_root=skills_root,
            mirror_as=METHOD_COMPAT_ALIAS,
        ).items()
    }
    compat_check = verify_tree_digests(skills_root / METHOD_COMPAT_ALIAS, compat_expected, check_no_unresolved_md=True)

    ref_errors = _check_resolved_skill_references_exist(
        skills_root,
        (*CANONICAL_SKILLS, METHOD_COMPAT_ALIAS),
        expected_root=safe_root,
    )
    errors.extend(ref_errors)

    hooks_path = safe_root / 'hooks.json'
    hooks_ok = False
    if not _is_regular_file_nofollow(hooks_path):
        errors.append(f'Missing Antigravity hooks.json: {hooks_path}')
    else:
        try:
            if _read_json_dict_strict(hooks_path) != build_antigravity_hooks_config(skills_root):
                errors.append(f'Antigravity hooks.json drift detected: {hooks_path}')
            else:
                hooks_ok = True
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            errors.append(f'Invalid Antigravity hooks.json: {exc}')

    all_skills_ok = all(chk['ok'] for chk in skill_checks.values()) and compat_check['ok']
    ok = (
        manifest_ok
        and hooks_ok
        and method_check['ok']
        and templates_check['ok']
        and agents_check['ok']
        and all_skills_ok
        and not errors
    )
    return {
        'harness': 'antigravity',
        'ok': ok,
        'root': str(safe_root),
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


# ---------------------------------------------------------------------------
# Codex
# ---------------------------------------------------------------------------

def _codex_subprocess_env(codex_home: Path) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k in _CODEX_SAFE_ENV_KEYS or k.upper() in _CODEX_SAFE_ENV_KEYS
    }
    env['CODEX_HOME'] = str(codex_home)
    if os.name == 'nt':
        env['NoDefaultCurrentDirectoryInExePath'] = '1'
    return env


def install_codex(
    bundle: SourceBundle,
    codex_home: Path,
    *,
    is_user_scope: bool,
    dry_run: bool,
    deps: RuntimeDeps,
    allow_cli_on_custom_root: bool = False,
) -> dict[str, Any]:
    safe_home = assert_safe_path(codex_home)
    marketplace_dir = safe_home / 'plugins' / f'{PLUGIN_NAME}-marketplace'
    runtime_dir = safe_home / 'plugins' / f'{PLUGIN_NAME}-runtime'
    method_root = runtime_dir / 'method'
    agents_root = runtime_dir / 'agents'
    skills_root = safe_home / 'skills'

    if bundle.codex_installer is None:
        raise SourceBundleError(
            f'Codex packager script not found at {bundle.source_dir.parent / "codex" / "install.py"}'
        )

    codex_bin = deps.which('codex')
    should_register_cli = bool(codex_bin) and (is_user_scope or allow_cli_on_custom_root)

    cmd = [sys.executable, '-I', '-B', str(bundle.codex_installer), '--output', str(marketplace_dir)]
    if should_register_cli:
        cmd.append('--install')

    cli_mode = 'offline-packaged'
    if codex_bin and not should_register_cli:
        cli_mode = 'isolated-packaged'
    elif should_register_cli:
        cli_mode = 'online-installed'

    codex_receipt: dict[str, Any] | None = None
    if not dry_run:
        _ensure_real_dir(marketplace_dir.parent)
        proc = deps.run_cmd(
            cmd,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            env=_codex_subprocess_env(safe_home),
            timeout=180,
            check=False,
        )
        if proc.returncode != 0:
            stderr_msg = (proc.stderr or proc.stdout or '').strip()
            if should_register_cli and 'Codex registration preflight blocked' in stderr_msg:
                # Marketplace build succeeded before --install preflight noticed existing registration.
                cli_mode = 'already-registered'
            else:
                raise RuntimeError(
                    f'Codex packager failed (exit {proc.returncode}): {stderr_msg}'
                )
        elif proc.stdout.strip():
            try:
                parsed_out = strict_json_loads(proc.stdout)
                codex_receipt = parsed_out if isinstance(parsed_out, dict) else {'raw_stdout': proc.stdout.strip()}
            except (ValueError, json.JSONDecodeError):
                codex_receipt = {'raw_stdout': proc.stdout.strip()}

    runtime_manifest = _build_synced_plugin_manifest(bundle)
    runtime_manifest_path = runtime_dir / 'plugin.json'
    if dry_run:
        runtime_manifest_changed = True
        if _is_regular_file_nofollow(runtime_manifest_path):
            try:
                runtime_manifest_changed = (_read_json_dict_strict(runtime_manifest_path) != runtime_manifest)
            except (ValueError, OSError, json.JSONDecodeError):
                runtime_manifest_changed = True
    else:
        _ensure_real_dir(runtime_dir)
        runtime_manifest_changed = atomic_write_json(runtime_manifest_path, runtime_manifest)

    method_stats = sync_owned_method_tree(method_root, bundle, dry_run=dry_run)
    agent_expected = build_expected_agent_files(
        bundle,
        plugin_root=runtime_dir,
        method_root=method_root,
        skills_root=skills_root,
        harness='codex',
    )
    agent_stats = sync_owned_tree(agents_root, agent_expected, dry_run=dry_run)

    prune_owned_legacy_skills(skills_root, owned_root=False, dry_run=dry_run)
    skill_stats: dict[str, dict[str, int]] = {}
    for skill in CANONICAL_SKILLS:
        expected = build_expected_skill_files(
            bundle,
            skill,
            plugin_root=runtime_dir,
            method_root=method_root,
            skills_root=skills_root,
        )
        skill_stats[skill] = sync_owned_tree(skills_root / skill, expected, dry_run=dry_run)

    compat_expected = build_expected_skill_files(
        bundle,
        METHOD_ROUTER_SKILL,
        plugin_root=runtime_dir,
        method_root=method_root,
        skills_root=skills_root,
        mirror_as=METHOD_COMPAT_ALIAS,
    )
    compat_stats = sync_owned_tree(skills_root / METHOD_COMPAT_ALIAS, compat_expected, dry_run=dry_run)

    return {
        'harness': 'codex',
        'root': str(safe_home),
        'marketplace_dir': str(marketplace_dir),
        'runtime_dir': str(runtime_dir),
        'version': bundle.version,
        'dry_run': dry_run,
        'cli_detected': bool(codex_bin),
        'cli_mode': cli_mode,
        'packager_command': cmd,
        'codex_receipt': codex_receipt,
        'runtime_manifest_changed': runtime_manifest_changed,
        'method': method_stats,
        'agents': agent_stats,
        'skills': skill_stats,
        'method_compat_alias': compat_stats,
    }


def verify_codex(bundle: SourceBundle, codex_home: Path) -> dict[str, Any]:
    safe_home = assert_safe_path(codex_home)
    marketplace_dir = safe_home / 'plugins' / f'{PLUGIN_NAME}-marketplace'
    runtime_dir = safe_home / 'plugins' / f'{PLUGIN_NAME}-runtime'
    method_root = runtime_dir / 'method'
    skills_root = safe_home / 'skills'
    errors: list[str] = []

    mp_ok = False
    mp_version: str | None = None
    receipt_path = marketplace_dir / 'build-receipt.json'
    mp_json_path = marketplace_dir / '.agents' / 'plugins' / 'marketplace.json'
    mp_plugin_manifest = marketplace_dir / 'plugins' / PLUGIN_NAME / '.codex-plugin' / 'plugin.json'
    mp_method_dir = marketplace_dir / 'plugins' / PLUGIN_NAME / 'method'

    if not _is_regular_file_nofollow(receipt_path):
        errors.append(f'Missing Codex build-receipt.json: {receipt_path}')
    elif not _is_regular_file_nofollow(mp_json_path):
        errors.append(f'Missing Codex marketplace.json: {mp_json_path}')
    elif not _is_regular_file_nofollow(mp_plugin_manifest):
        errors.append(f'Missing Codex .codex-plugin/plugin.json: {mp_plugin_manifest}')
    else:
        try:
            receipt = _read_json_dict_strict(receipt_path)
            mp_json = _read_json_dict_strict(mp_json_path)
            pl_manifest = _read_json_dict_strict(mp_plugin_manifest)
            mp_version = receipt.get('upstream_version')
            pl_ver = pl_manifest.get('version')
            pl_ver_valid = isinstance(pl_ver, str) and (
                pl_ver == bundle.version or bool(re.match(rf'^{re.escape(bundle.version)}-codex\.[0-9]+$', pl_ver))
            )
            raw_skills = receipt.get('skills')
            valid_skills_list = isinstance(raw_skills, list) and all(isinstance(s, str) for s in raw_skills)
            mp_plugins = mp_json.get('plugins')
            expected_rel_src = f'./plugins/{PLUGIN_NAME}'
            mp_has_plugin = (
                isinstance(mp_json.get('name'), str)
                and bool(mp_json['name'].strip())
                and isinstance(mp_plugins, list)
                and any(
                    isinstance(entry, dict)
                    and entry.get('name') == PLUGIN_NAME
                    and (
                        entry.get('source') == expected_rel_src
                        or (
                            isinstance(entry.get('source'), dict)
                            and entry['source'].get('source') == 'local'
                            and entry['source'].get('path') == expected_rel_src
                        )
                    )
                    for entry in mp_plugins
                )
            )
            if mp_version != bundle.version:
                errors.append(f'Codex receipt version mismatch: expected {bundle.version}, got {mp_version}')
            elif not pl_ver_valid:
                errors.append(f'Codex plugin manifest version mismatch: {pl_ver!r}')
            elif not mp_has_plugin:
                errors.append(f'Codex marketplace.json missing valid {PLUGIN_NAME} local registration')
            elif not valid_skills_list or sorted(raw_skills) != sorted(CANONICAL_SKILLS):
                errors.append(f'Codex receipt skills list is malformed or does not match {len(CANONICAL_SKILLS)} canonical skills')
            else:
                mp_ok = True
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            errors.append(f'Invalid Codex marketplace metadata: {exc}')

    mp_templates_check = verify_templates_v2(mp_method_dir, bundle)

    runtime_manifest_ok = False
    runtime_version: str | None = None
    runtime_manifest_path = runtime_dir / 'plugin.json'
    if not _is_regular_file_nofollow(runtime_manifest_path):
        errors.append(f'Missing Codex runtime plugin.json: {runtime_manifest_path}')
    else:
        try:
            rm = _read_json_dict_strict(runtime_manifest_path)
            runtime_version = rm.get('version')
            if rm.get('name') != PLUGIN_NAME or runtime_version != bundle.version:
                errors.append(f'Codex runtime manifest mismatch: {rm.get("name")!r} {runtime_version!r}')
            else:
                runtime_manifest_ok = True
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            errors.append(f'Invalid Codex runtime plugin.json: {exc}')

    method_check = verify_tree_digests(method_root, bundle.method_digests)
    templates_check = verify_templates_v2(method_root, bundle)
    agents_root = runtime_dir / 'agents'
    expected_agents = {
        rel: sha256_bytes(data)
        for rel, data in build_expected_agent_files(
            bundle,
            plugin_root=runtime_dir,
            method_root=method_root,
            skills_root=skills_root,
            harness='codex',
        ).items()
    }
    agents_check = verify_tree_digests(agents_root, expected_agents, check_no_unresolved_md=True)

    skill_checks: dict[str, dict[str, Any]] = {}
    for skill in CANONICAL_SKILLS:
        expected = {
            rel: sha256_bytes(data)
            for rel, data in build_expected_skill_files(
                bundle,
                skill,
                plugin_root=runtime_dir,
                method_root=method_root,
                skills_root=skills_root,
            ).items()
        }
        skill_checks[skill] = verify_tree_digests(
            skills_root / skill,
            expected,
            check_no_unresolved_md=True,
            forbidden_substrings=('/.gemini/', '\\.gemini\\'),
        )

    compat_expected = {
        rel: sha256_bytes(data)
        for rel, data in build_expected_skill_files(
            bundle,
            METHOD_ROUTER_SKILL,
            plugin_root=runtime_dir,
            method_root=method_root,
            skills_root=skills_root,
            mirror_as=METHOD_COMPAT_ALIAS,
        ).items()
    }
    compat_check = verify_tree_digests(
        skills_root / METHOD_COMPAT_ALIAS,
        compat_expected,
        check_no_unresolved_md=True,
        forbidden_substrings=('/.gemini/', '\\.gemini\\'),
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
        mp_ok
        and mp_templates_check['ok']
        and runtime_manifest_ok
        and method_check['ok']
        and templates_check['ok']
        and agents_check['ok']
        and all_skills_ok
        and not errors
    )
    return {
        'harness': 'codex',
        'ok': ok,
        'root': str(safe_home),
        'marketplace_dir': str(marketplace_dir),
        'runtime_dir': str(runtime_dir),
        'version': runtime_version or mp_version,
        'expected_version': bundle.version,
        'marketplace_ok': mp_ok,
        'marketplace_templates_v2_check': mp_templates_check,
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
