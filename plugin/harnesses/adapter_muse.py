"""Muse Code and Claude foreign-import installation and SHA-256 verification adapter."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any

from harnesses.bundle_sync import (
    _build_muse_manifest,
    _check_resolved_skill_references_exist,
    _read_json_dict_strict,
    build_expected_skill_files,
    prune_owned_legacy_skills,
    sync_owned_method_tree,
    sync_owned_tree,
    verify_templates_v2,
    verify_tree_digests,
)
from harnesses.fs_safety import (
    CANONICAL_SKILLS,
    LEGACY_RENAMED_SKILLS,
    MUSE_SUPPORTED_MANIFEST_FIELDS,
    PLUGIN_NAME,
    RuntimeDeps,
    SecurityError,
    SourceBundle,
    _ensure_real_dir,
    _is_real_dir_nofollow,
    _is_regular_file_nofollow,
    _lexists,
    assert_safe_path,
    atomic_write_json,
    read_regular_bytes,
    safe_remove_entry,
    sha256_bytes,
    sha256_file,
    strict_json_loads,
    walk_safe_files,
)

_WIN_CMD_UNSAFE_RE = re.compile(r'[&|<>^%!\r\n\x00"]')


def _resolve_trusted_muse_bin(deps: RuntimeDeps) -> str | None:
    cwd_abs = Path(os.path.abspath(str(Path.cwd())))
    if deps.which is shutil.which:
        raw_path = os.environ.get('PATH', '')
        safe_dirs: list[str] = []
        for entry in raw_path.split(os.pathsep):
            seg = entry.strip().strip('"')
            if not seg or seg in {'.', '..'}:
                continue
            cand_dir = Path(seg)
            if not cand_dir.is_absolute():
                continue
            abs_dir = Path(os.path.abspath(str(cand_dir)))
            if abs_dir == cwd_abs or abs_dir.is_relative_to(cwd_abs):
                continue
            safe_dirs.append(str(abs_dir))
        found = shutil.which('muse', path=os.pathsep.join(safe_dirs)) if safe_dirs else None
    else:
        found = deps.which('muse')
    if not found:
        return None
    found_str = str(found).strip()
    if not found_str or '..' in Path(found_str).parts:
        return None
    cand = Path(found_str)
    if not cand.is_absolute():
        return None
    abs_bin = Path(os.path.abspath(str(cand)))
    if abs_bin == cwd_abs or abs_bin.is_relative_to(cwd_abs):
        return None
    if not _is_regular_file_nofollow(abs_bin):
        return None
    if os.name == 'nt' and abs_bin.suffix.lower() in {'.cmd', '.bat'}:
        native_candidates = sorted(
            abs_bin.parent.glob('muse-bin-*.exe'),
            key=lambda p: p.name,
            reverse=True,
        )
        for nat in native_candidates:
            if _is_regular_file_nofollow(nat):
                return str(nat)
    return str(abs_bin)

# ---------------------------------------------------------------------------
# Muse Code
# ---------------------------------------------------------------------------

def _is_our_claude_plugin(plugin_dir: Path) -> bool:
    manifest_path = plugin_dir / '.claude-plugin' / 'plugin.json'
    if not _is_regular_file_nofollow(manifest_path):
        return False
    try:
        data = _read_json_dict_strict(manifest_path)
    except (ValueError, OSError, json.JSONDecodeError):
        return False
    return data.get('name') == PLUGIN_NAME


def _sync_claude_foreign_import(
    bundle: SourceBundle,
    claude_config_dir: Path | None,
    *,
    dry_run: bool,
) -> dict[str, Any]:
    if claude_config_dir is None:
        return {'status': 'skipped-isolated'}
    safe_claude = assert_safe_path(claude_config_dir)
    dest = safe_claude / 'skills' / PLUGIN_NAME
    if not _lexists(dest):
        return {'status': 'absent', 'path': str(dest)}
    if not _is_real_dir_nofollow(dest):
        raise SecurityError(f'Claude plugin path is not a real directory: {dest}')
    if not _is_our_claude_plugin(dest):
        raise SecurityError(f'Refusing to overwrite unrelated directory at {dest}')
    src_files = walk_safe_files(bundle.source_dir)
    expected = {rel: read_regular_bytes(path) for rel, path in src_files.items()}
    stats = sync_owned_tree(dest, expected, dry_run=dry_run)
    return {'status': 'refreshed', 'path': str(dest), 'stats': stats}


def _verify_claude_foreign_import(
    bundle: SourceBundle,
    claude_config_dir: Path | None,
) -> dict[str, Any]:
    if claude_config_dir is None:
        return {'ok': True, 'status': 'skipped-isolated'}
    safe_claude = assert_safe_path(claude_config_dir)
    dest = safe_claude / 'skills' / PLUGIN_NAME
    if not _lexists(dest):
        return {'ok': True, 'status': 'absent', 'path': str(dest)}
    if not _is_real_dir_nofollow(dest) or not _is_our_claude_plugin(dest):
        return {'ok': False, 'status': 'invalid', 'path': str(dest)}
    manifest = _read_json_dict_strict(dest / '.claude-plugin' / 'plugin.json')
    version_ok = (manifest.get('version') == bundle.version)
    method_check = verify_tree_digests(dest / 'method', bundle.method_digests)
    templates_check = verify_templates_v2(dest / 'method', bundle)
    skills_ok = all(
        verify_tree_digests(
            dest / 'skills' / skill,
            {rel: sha256_file(path) for rel, path in bundle.skill_paths[skill].items()},
        )['ok']
        for skill in CANONICAL_SKILLS
    )
    return {
        'ok': version_ok and method_check['ok'] and templates_check['ok'] and skills_ok,
        'status': 'present',
        'path': str(dest),
        'version': manifest.get('version'),
        'method_ok': method_check['ok'],
        'templates_v2_verified': templates_check['verified_count'],
        'skills_ok': skills_ok,
    }


def _update_muse_settings(settings_path: Path, *, dry_run: bool) -> dict[str, Any]:
    safe_path = assert_safe_path(settings_path)
    if _lexists(safe_path):
        data = _read_json_dict_strict(safe_path)
    else:
        data = {}

    skills_obj = data.get('skills')
    if skills_obj is None:
        skills_obj = {}
        data['skills'] = skills_obj
    elif not isinstance(skills_obj, dict):
        raise ValueError(f'Expected object for "skills" in {safe_path}')

    activation_obj = skills_obj.get('activation')
    if activation_obj is None:
        activation_obj = {}
        skills_obj['activation'] = activation_obj
    elif not isinstance(activation_obj, dict):
        raise ValueError(f'Expected object for "skills.activation" in {safe_path}')

    plugin_obj = activation_obj.get('plugin')
    if plugin_obj is None:
        plugin_obj = {}
        activation_obj['plugin'] = plugin_obj
    elif not isinstance(plugin_obj, dict):
        raise ValueError(f'Expected object for "skills.activation.plugin" in {safe_path}')

    updated_keys: list[str] = []
    for legacy in LEGACY_RENAMED_SKILLS:
        lkey = f'plugin:{PLUGIN_NAME}:{legacy}'
        if lkey in plugin_obj:
            del plugin_obj[lkey]
            updated_keys.append(lkey)
    for skill in CANONICAL_SKILLS:
        key = f'plugin:{PLUGIN_NAME}:{skill}'
        if plugin_obj.get(key) != 'on':
            plugin_obj[key] = 'on'
            updated_keys.append(key)

    if dry_run:
        changed = bool(updated_keys) or not _lexists(safe_path)
    else:
        changed = atomic_write_json(safe_path, data)

    return {'path': str(safe_path), 'changed': changed, 'activated_count': len(CANONICAL_SKILLS), 'updated_keys': updated_keys}


def _parse_muse_validate_payload(
    rc: int,
    val_json: dict[str, Any] | None,
) -> tuple[bool, int, list[dict[str, Any]], str | None]:
    if rc != 0 or not isinstance(val_json, dict) or val_json.get('valid') is not True:
        return False, 0, [], None
    raw_diags = val_json.get('diagnostics', [])
    if not isinstance(raw_diags, list):
        return False, 0, [{'severity': 'error', 'message': 'Malformed diagnostics field in Muse CLI output'}], None
    error_diags = [
        d if isinstance(d, dict) else {'severity': 'error', 'message': f'Malformed diagnostic entry: {d!r}'}
        for d in raw_diags
        if not isinstance(d, dict) or d.get('severity') == 'error'
    ]
    plugin_obj = val_json.get('plugin')
    compat_summary: str | None = None
    if plugin_obj is not None:
        if not isinstance(plugin_obj, dict):
            return False, len(raw_diags), [{'severity': 'error', 'message': 'Malformed plugin field in Muse CLI output'}], None
        compat_obj = plugin_obj.get('compatibility')
        if compat_obj is not None:
            if not isinstance(compat_obj, dict):
                return False, len(raw_diags), [{'severity': 'error', 'message': 'Malformed compatibility field in Muse CLI output'}], None
            raw_sum = compat_obj.get('summary')
            if isinstance(raw_sum, str):
                compat_summary = raw_sum
    return (not error_diags), len(raw_diags), error_diags, compat_summary


def _run_muse_cli(
    muse_bin: str,
    args: list[str],
    deps: RuntimeDeps,
) -> tuple[int, dict[str, Any] | None, str]:
    if os.name == 'nt' and muse_bin.lower().endswith(('.cmd', '.bat')):
        for arg in (muse_bin, *args):
            if _WIN_CMD_UNSAFE_RE.search(arg):
                raise SecurityError(f'Unsafe Windows batch metacharacter rejected in Muse CLI argument: {arg!r}')
    try:
        proc = deps.run_cmd(
            [muse_bin, *args],
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=60,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return -1, None, f'Muse CLI timed out after {exc.timeout}s'
    except OSError as exc:
        return -1, None, f'Muse CLI execution failed: {exc}'
    parsed: dict[str, Any] | None = None
    if proc.stdout and proc.stdout.strip():
        try:
            obj = strict_json_loads(proc.stdout)
            if isinstance(obj, dict):
                parsed = obj
        except (ValueError, json.JSONDecodeError):
            parsed = None
    err = (proc.stderr or proc.stdout or '').strip()
    return proc.returncode, parsed, err


def install_muse(
    bundle: SourceBundle,
    muse_config_dir: Path,
    *,
    claude_config_dir: Path | None,
    is_user_scope: bool,
    dry_run: bool,
    deps: RuntimeDeps,
    allow_cli_on_custom_root: bool = False,
) -> dict[str, Any]:
    safe_muse = assert_safe_path(muse_config_dir)
    bundle_dir = safe_muse / 'plugins' / PLUGIN_NAME
    manifest_dir = bundle_dir / '.claude-plugin'
    manifest_path = manifest_dir / 'plugin.json'
    method_root = bundle_dir / 'method'
    skills_root = bundle_dir / 'skills'
    stale_agents_dir = bundle_dir / 'agents'

    muse_manifest = _build_muse_manifest(bundle)
    if dry_run:
        manifest_changed = True
        if _is_regular_file_nofollow(manifest_path):
            try:
                manifest_changed = (_read_json_dict_strict(manifest_path) != muse_manifest)
            except (ValueError, OSError, json.JSONDecodeError):
                manifest_changed = True
    else:
        _ensure_real_dir(manifest_dir)
        manifest_changed = atomic_write_json(manifest_path, muse_manifest)
        if _lexists(stale_agents_dir):
            safe_remove_entry(stale_agents_dir)

    method_stats = sync_owned_method_tree(method_root, bundle, dry_run=dry_run)

    prune_owned_legacy_skills(skills_root, owned_root=True, dry_run=dry_run)
    skill_stats: dict[str, dict[str, int]] = {}
    for skill in CANONICAL_SKILLS:
        expected = build_expected_skill_files(
            bundle,
            skill,
            plugin_root=bundle_dir,
            method_root=method_root,
            skills_root=skills_root,
        )
        skill_stats[skill] = sync_owned_tree(skills_root / skill, expected, dry_run=dry_run)

    claude_refresh = _sync_claude_foreign_import(bundle, claude_config_dir, dry_run=dry_run)
    settings_result = _update_muse_settings(safe_muse / 'settings.json', dry_run=dry_run)

    muse_bin = _resolve_trusted_muse_bin(deps)
    cli_report: dict[str, Any] = {
        'cli_detected': bool(muse_bin),
        'cli_mode': 'offline-packaged',
        'validate': None,
        'install': None,
        'enable': None,
    }
    if muse_bin and not dry_run:
        rc, val_json, err = _run_muse_cli(muse_bin, ['plugins', 'validate', str(bundle_dir), '--json'], deps)
        is_valid, diag_count, error_diags, compat_summary = _parse_muse_validate_payload(rc, val_json)
        if not is_valid:
            if error_diags:
                raise RuntimeError(f'muse plugins validate reported errors: {error_diags}')
            raise RuntimeError(f'muse plugins validate failed (exit {rc}): {err}')
        cli_report['validate'] = {
            'valid': True,
            'diagnostics_count': diag_count,
            'error_count': len(error_diags),
            'compatibility': compat_summary,
        }

        if is_user_scope or allow_cli_on_custom_root:
            rc_inst, inst_json, err_inst = _run_muse_cli(
                muse_bin,
                ['plugins', 'install', str(bundle_dir), '--scope', 'user', '--json'],
                deps,
            )
            if rc_inst != 0:
                raise RuntimeError(f'muse plugins install failed (exit {rc_inst}): {err_inst}')
            rc_en, en_json, err_en = _run_muse_cli(
                muse_bin,
                ['plugins', 'enable', PLUGIN_NAME, '--json'],
                deps,
            )
            if rc_en != 0:
                raise RuntimeError(f'muse plugins enable failed (exit {rc_en}): {err_en}')
            cli_report['cli_mode'] = 'user-scope-installed'
            cli_report['install'] = inst_json or {'ok': True}
            cli_report['enable'] = en_json or {'ok': True}
        else:
            cli_report['cli_mode'] = 'isolated-validated'
    elif muse_bin and dry_run:
        cli_report['cli_mode'] = 'dry-run-planned'

    return {
        'harness': 'muse',
        'root': str(safe_muse),
        'bundle_dir': str(bundle_dir),
        'version': bundle.version,
        'dry_run': dry_run,
        'manifest_changed': manifest_changed,
        'method': method_stats,
        'skills': skill_stats,
        'claude_foreign_import': claude_refresh,
        'settings': settings_result,
        'cli': cli_report,
    }


def verify_muse(
    bundle: SourceBundle,
    muse_config_dir: Path,
    *,
    claude_config_dir: Path | None,
    deps: RuntimeDeps,
) -> dict[str, Any]:
    safe_muse = assert_safe_path(muse_config_dir)
    bundle_dir = safe_muse / 'plugins' / PLUGIN_NAME
    manifest_path = bundle_dir / '.claude-plugin' / 'plugin.json'
    method_root = bundle_dir / 'method'
    skills_root = bundle_dir / 'skills'
    errors: list[str] = []

    manifest_ok = False
    observed_version: str | None = None
    if not _is_regular_file_nofollow(manifest_path):
        errors.append(f'Missing Muse bundle manifest: {manifest_path}')
    else:
        try:
            manifest = _read_json_dict_strict(manifest_path)
            expected_manifest = _build_muse_manifest(bundle)
            observed_version = manifest.get('version')
            extra_fields = sorted(set(manifest) - set(MUSE_SUPPORTED_MANIFEST_FIELDS))
            if manifest.get('name') != PLUGIN_NAME:
                errors.append(f'Unexpected Muse manifest name: {manifest.get("name")!r}')
            elif observed_version != bundle.version:
                errors.append(f'Muse manifest version mismatch: expected {bundle.version}, got {observed_version}')
            elif extra_fields:
                errors.append(f'Muse manifest contains unsupported fields: {extra_fields}')
            elif manifest != expected_manifest:
                errors.append('Muse manifest metadata differs from expected canonical manifest')
            else:
                manifest_ok = True
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            errors.append(f'Invalid Muse manifest: {exc}')

    if _lexists(bundle_dir / 'agents'):
        errors.append(f'Unexpected agents/ directory in Muse bundle: {bundle_dir / "agents"}')

    method_check = verify_tree_digests(method_root, bundle.method_digests)
    templates_check = verify_templates_v2(method_root, bundle)

    skill_checks: dict[str, dict[str, Any]] = {}
    for skill in CANONICAL_SKILLS:
        expected = {
            rel: sha256_bytes(data)
            for rel, data in build_expected_skill_files(
                bundle,
                skill,
                plugin_root=bundle_dir,
                method_root=method_root,
                skills_root=skills_root,
            ).items()
        }
        skill_checks[skill] = verify_tree_digests(skills_root / skill, expected, check_no_unresolved_md=True)

    errors.extend(
        _check_resolved_skill_references_exist(
            skills_root,
            CANONICAL_SKILLS,
            expected_root=bundle_dir,
        )
    )

    settings_path = safe_muse / 'settings.json'
    settings_ok = False
    missing_activations: list[str] = []
    if not _is_regular_file_nofollow(settings_path):
        errors.append(f'Missing Muse settings.json: {settings_path}')
    else:
        try:
            settings = _read_json_dict_strict(settings_path)
            skills_cfg = settings.get('skills')
            act_cfg = skills_cfg.get('activation') if isinstance(skills_cfg, dict) else None
            plugin_act = act_cfg.get('plugin') if isinstance(act_cfg, dict) else None
            if not isinstance(skills_cfg, dict) or not isinstance(act_cfg, dict) or not isinstance(plugin_act, dict):
                errors.append('Muse settings.json skills.activation.plugin is missing or not a JSON object')
            else:
                for skill in CANONICAL_SKILLS:
                    key = f'plugin:{PLUGIN_NAME}:{skill}'
                    if plugin_act.get(key) != 'on':
                        missing_activations.append(key)
                stale_legacy = [
                    f'plugin:{PLUGIN_NAME}:{lsk}'
                    for lsk in LEGACY_RENAMED_SKILLS
                    if f'plugin:{PLUGIN_NAME}:{lsk}' in plugin_act
                ]
                if missing_activations:
                    errors.append(f'Missing Muse skill activations: {missing_activations}')
                elif stale_legacy:
                    errors.append(f'Stale legacy Muse skill activations remain: {stale_legacy}')
                else:
                    settings_ok = True
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            errors.append(f'Invalid Muse settings.json: {exc}')

    claude_check = _verify_claude_foreign_import(bundle, claude_config_dir)
    if not claude_check['ok']:
        errors.append(f'Claude foreign-import verification failed: {claude_check}')

    muse_validate: dict[str, Any] = {'ran': False}
    muse_bin = _resolve_trusted_muse_bin(deps)
    if muse_bin and _is_real_dir_nofollow(bundle_dir):
        rc, val_json, err = _run_muse_cli(muse_bin, ['plugins', 'validate', str(bundle_dir), '--json'], deps)
        valid, diag_count, error_diags, compat_summary = _parse_muse_validate_payload(rc, val_json)
        muse_validate = {
            'ran': True,
            'valid': valid,
            'diagnostics_count': diag_count,
            'error_count': len(error_diags),
            'compatibility': compat_summary,
        }
        if not valid:
            errors.append(f'muse plugins validate failed: {err or error_diags}')

    all_skills_ok = all(chk['ok'] for chk in skill_checks.values())
    ok = (
        manifest_ok
        and method_check['ok']
        and templates_check['ok']
        and all_skills_ok
        and settings_ok
        and claude_check['ok']
        and (not muse_validate['ran'] or muse_validate['valid'])
        and not errors
    )
    return {
        'harness': 'muse',
        'ok': ok,
        'root': str(safe_muse),
        'bundle_dir': str(bundle_dir),
        'version': observed_version,
        'expected_version': bundle.version,
        'manifest_ok': manifest_ok,
        'settings_ok': settings_ok,
        'templates_v2_verified': templates_check['verified_count'],
        'templates_v2_expected': templates_check['expected_count'],
        'skills_verified': sum(1 for chk in skill_checks.values() if chk['ok']),
        'skills_expected': len(CANONICAL_SKILLS),
        'method_check': method_check,
        'templates_v2_check': templates_check,
        'skills_checks': skill_checks,
        'claude_foreign_import': claude_check,
        'muse_validate': muse_validate,
        'errors': errors,
    }
