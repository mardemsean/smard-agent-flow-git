#!/usr/bin/env python3
"""Cross-platform installer, updater, and verifier for smard-agent-flow v0.8.0 across agent harnesses."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from harnesses.adapter_kimi import install_kimi, verify_kimi  # noqa: E402
from harnesses.adapter_muse import install_muse, verify_muse  # noqa: E402
from harnesses.adapters_agy_codex import (  # noqa: E402
    install_antigravity,
    install_codex,
    verify_antigravity,
    verify_codex,
)
from harnesses.bundle_sync import (  # noqa: E402
    build_expected_agent_files,
    build_expected_skill_files,
    load_source_bundle,
    prune_owned_legacy_skills,
    rewrite_markdown_bytes,
    sync_owned_method_tree,
    sync_owned_tree,
    verify_templates_v2,
    verify_tree_digests,
)
from harnesses.fs_safety import (  # noqa: E402
    ALL_HARNESSES,
    CANONICAL_SKILLS,
    EXPECTED_TEMPLATES_V2_COUNT,
    LEGACY_RENAMED_SKILLS,
    METHOD_COMPAT_ALIAS,
    METHOD_CORE_DOCS,
    METHOD_ROUTER_SKILL,
    MUSE_SUPPORTED_MANIFEST_FIELDS,
    PLUGIN_NAME,
    SYNCED_MANIFEST_FIELDS,
    TEMPLATES_V2_REL,
    UNRESOLVED_PLACEHOLDERS,
    HarnessPaths,
    RuntimeDeps,
    SecurityError,
    SourceBundle,
    SourceBundleError,
    assert_safe_path,
    atomic_write_bytes,
    atomic_write_json,
    default_antigravity_root,
    default_claude_config_dir,
    default_codex_home,
    default_kimi_home,
    default_muse_config_dir,
    default_source_dir,
    is_reparse_or_symlink,
    read_regular_bytes,
    safe_remove_entry,
    sha256_bytes,
    sha256_file,
    walk_safe_files,
)

# ---------------------------------------------------------------------------
# Orchestration & CLI
# ---------------------------------------------------------------------------

def parse_harnesses_arg(raw: str) -> tuple[str, ...]:
    tokens = [part.strip().lower() for part in raw.split(',') if part.strip()]
    if not tokens:
        raise ValueError('At least one harness must be specified')
    unknown = [t for t in tokens if t != 'all' and t not in ALL_HARNESSES]
    if unknown:
        raise ValueError(f'Unknown harness target(s): {", ".join(unknown)}. Valid: {", ".join(ALL_HARNESSES)}, all')
    if 'all' in tokens:
        if len(tokens) > 1:
            raise ValueError('Target "all" cannot be combined with individual harness names')
        return ALL_HARNESSES
    ordered: list[str] = []
    for name in ALL_HARNESSES:
        if name in tokens and name not in ordered:
            ordered.append(name)
    return tuple(ordered)


def resolve_harness_paths(
    *,
    harnesses: tuple[str, ...] = ALL_HARNESSES,
    antigravity_root: Path | None = None,
    codex_home: Path | None = None,
    kimi_home: Path | None = None,
    muse_config_dir: Path | None = None,
    claude_config_dir: Path | None = None,
) -> HarnessPaths:
    wanted = frozenset(harnesses)
    unused_placeholder = Path('.')

    resolved_agy = assert_safe_path(antigravity_root or default_antigravity_root()) if 'antigravity' in wanted else unused_placeholder
    resolved_kimi = assert_safe_path(kimi_home or default_kimi_home()) if 'kimi' in wanted else unused_placeholder

    if 'codex' in wanted:
        def_codex = default_codex_home()
        resolved_codex = assert_safe_path(codex_home or def_codex)
        codex_is_user_scope = (
            codex_home is None
            or os.path.normcase(str(resolved_codex)) == os.path.normcase(str(assert_safe_path(def_codex)))
        )
    else:
        resolved_codex = unused_placeholder
        codex_is_user_scope = False

    if 'muse' in wanted:
        def_muse = default_muse_config_dir()
        resolved_muse = assert_safe_path(muse_config_dir or def_muse)
        muse_is_user_scope = (
            muse_config_dir is None
            or os.path.normcase(str(resolved_muse)) == os.path.normcase(str(assert_safe_path(def_muse)))
        )
        if claude_config_dir is not None:
            resolved_claude: Path | None = assert_safe_path(claude_config_dir)
        elif muse_is_user_scope:
            resolved_claude = assert_safe_path(default_claude_config_dir())
        else:
            resolved_claude = None
    else:
        resolved_muse = unused_placeholder
        muse_is_user_scope = False
        resolved_claude = None

    return HarnessPaths(
        antigravity_root=resolved_agy,
        codex_home=resolved_codex,
        kimi_home=resolved_kimi,
        muse_config_dir=resolved_muse,
        claude_config_dir=resolved_claude,
        codex_is_user_scope=codex_is_user_scope,
        muse_is_user_scope=muse_is_user_scope,
    )


def run_harnesses(
    *,
    source_dir: Path,
    harnesses: tuple[str, ...],
    paths: HarnessPaths,
    dry_run: bool = False,
    verify_only: bool = False,
    codex_installer: Path | None = None,
    deps: RuntimeDeps | None = None,
    allow_cli_on_custom_root: bool = False,
) -> dict[str, Any]:
    """Execute install and/or verification across all requested harnesses."""
    runtime = deps or RuntimeDeps()
    effective_codex_installer = codex_installer
    if effective_codex_installer is None and 'codex' in harnesses:
        safe_src_dir = assert_safe_path(source_dir)
        plugin_parent = assert_safe_path(safe_src_dir.parent)
        sibling_codex = plugin_parent / 'codex' / 'install.py'
        if sibling_codex.is_relative_to(plugin_parent):
            effective_codex_installer = sibling_codex
    bundle = load_source_bundle(source_dir, codex_installer=effective_codex_installer)

    install_results: dict[str, Any] = {}
    verify_results: dict[str, Any] = {}

    for target in harnesses:
        if not verify_only:
            if target == 'antigravity':
                install_results[target] = install_antigravity(bundle, paths.antigravity_root, dry_run=dry_run)
            elif target == 'codex':
                install_results[target] = install_codex(
                    bundle,
                    paths.codex_home,
                    is_user_scope=paths.codex_is_user_scope,
                    dry_run=dry_run,
                    deps=runtime,
                    allow_cli_on_custom_root=allow_cli_on_custom_root,
                )
            elif target == 'kimi':
                install_results[target] = install_kimi(bundle, paths.kimi_home, dry_run=dry_run)
            elif target == 'muse':
                install_results[target] = install_muse(
                    bundle,
                    paths.muse_config_dir,
                    claude_config_dir=paths.claude_config_dir,
                    is_user_scope=paths.muse_is_user_scope,
                    dry_run=dry_run,
                    deps=runtime,
                    allow_cli_on_custom_root=allow_cli_on_custom_root,
                )

        if verify_only or not dry_run:
            if target == 'antigravity':
                verify_results[target] = verify_antigravity(bundle, paths.antigravity_root)
            elif target == 'codex':
                verify_results[target] = verify_codex(bundle, paths.codex_home)
            elif target == 'kimi':
                verify_results[target] = verify_kimi(bundle, paths.kimi_home)
            elif target == 'muse':
                verify_results[target] = verify_muse(
                    bundle,
                    paths.muse_config_dir,
                    claude_config_dir=paths.claude_config_dir,
                    deps=runtime,
                )

    install_ok = all(res.get('ok', True) and not res.get('errors') for res in install_results.values())
    overall_ok = install_ok if (dry_run and not verify_only) else (install_ok and all(res['ok'] for res in verify_results.values()))
    return {
        'plugin': PLUGIN_NAME,
        'version': bundle.version,
        'source': str(bundle.source_dir),
        'mode': 'verify-only' if verify_only else ('dry-run' if dry_run else 'install-and-verify'),
        'harnesses': list(harnesses),
        'ok': overall_ok,
        'install': install_results,
        'verify': verify_results,
    }


def _format_human_report(report: dict[str, Any]) -> str:
    lines = [
        f'{report["plugin"]} v{report["version"]} ({report["mode"]}) — {"OK" if report["ok"] else "FAILED"}',
        f'Source: {report["source"]}',
    ]
    for target in report['harnesses']:
        inst = report['install'].get(target)
        ver = report['verify'].get(target)
        if ver is not None:
            inst_ok = True if inst is None else (inst.get('ok', True) and not inst.get('errors'))
            status = 'PASS' if (ver['ok'] and inst_ok) else 'FAIL'
            lines.append(
                f'  [{status}] {target}: version={ver["version"]} '
                f'skills={ver["skills_verified"]}/{ver["skills_expected"]} '
                f'templates-v2={ver["templates_v2_verified"]}/{ver["templates_v2_expected"]} '
                f'root={ver["root"]}'
            )
            if inst is not None:
                for err in inst.get('errors', []):
                    lines.append(f'         install_error: {err}')
            for err in ver.get('errors', []):
                lines.append(f'         error: {err}')
        elif inst is not None:
            lines.append(
                f'  [PLAN] {target}: version={inst["version"]} '
                f'method_writes={inst["method"]["written"]} root={inst["root"]}'
            )
    return '\n'.join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='Install, update, and verify smard-agent-flow across Antigravity, Codex, Kimi Code, and Muse Code.'
    )
    parser.add_argument(
        '--source',
        type=Path,
        default=None,
        help='Canonical plugin/smard-agent-flow directory (defaults to sibling smard-agent-flow/ next to this script).',
    )
    parser.add_argument(
        '--codex-installer',
        type=Path,
        default=None,
        help='Path to plugin/codex/install.py (defaults to <source>/../codex/install.py).',
    )
    parser.add_argument(
        '--harnesses',
        default='all',
        help='Comma-separated list of antigravity,codex,kimi,muse or "all" (default: all).',
    )
    parser.add_argument('--dry-run', action='store_true', help='Compute install plan without writing any files.')
    parser.add_argument('--verify-only', action='store_true', help='Verify existing installations without mutating files.')
    parser.add_argument('--json', action='store_true', dest='as_json', help='Emit structured JSON output.')
    parser.add_argument('--antigravity-root', type=Path, default=None, help='Override Antigravity plugin directory.')
    parser.add_argument('--codex-home', type=Path, default=None, help='Override Codex home directory.')
    parser.add_argument('--kimi-home', type=Path, default=None, help='Override Kimi Code home directory.')
    parser.add_argument('--muse-config-dir', type=Path, default=None, help='Override Muse Code config directory.')
    parser.add_argument('--claude-config-dir', type=Path, default=None, help='Override Claude Code config directory.')
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.dry_run and args.verify_only:
        parser.error('--dry-run and --verify-only are mutually exclusive')

    try:
        harnesses = parse_harnesses_arg(args.harnesses)
        source_dir = args.source if args.source is not None else default_source_dir()
        paths = resolve_harness_paths(
            harnesses=harnesses,
            antigravity_root=args.antigravity_root,
            codex_home=args.codex_home,
            kimi_home=args.kimi_home,
            muse_config_dir=args.muse_config_dir,
            claude_config_dir=args.claude_config_dir,
        )
        report = run_harnesses(
            source_dir=source_dir,
            harnesses=harnesses,
            paths=paths,
            dry_run=args.dry_run,
            verify_only=args.verify_only,
            codex_installer=args.codex_installer,
        )
    except (SecurityError, SourceBundleError, ValueError, RuntimeError, OSError) as exc:
        if args.as_json:
            print(json.dumps({'ok': False, 'error': str(exc)}, indent=2, ensure_ascii=False, allow_nan=False))
        else:
            print(f'ERROR: {exc}', file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False))
    else:
        print(_format_human_report(report))
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
