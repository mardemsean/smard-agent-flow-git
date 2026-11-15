#!/usr/bin/env python3
"""Package canonical skills for Codex; optionally register using its native CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[1] / 'smard-agent-flow'
NAME = 'smard-agent-flow'
MARKETPLACE = 'smard-agent-flow-local'
ADAPTER_VERSION = '3'


def encode(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode('utf-8')


def read_manifest(source):
    meta = json.loads((source / '.claude-plugin/plugin.json').read_text(encoding='utf-8'))
    if meta['name'] != NAME:
        raise ValueError('Unexpected plugin identity')
    return meta


def payload(source, destination):
    source, destination = source.resolve(), destination.resolve()
    if source == destination or source.is_relative_to(destination) or destination.is_relative_to(source):
        raise ValueError('Source and destination must not overlap')
    meta = read_manifest(source)
    skills = sorted((source / 'skills').glob('*/SKILL.md'))
    if len(skills) < 10 or not (source / 'skills/handoff/SKILL.md').is_file():
        raise ValueError('Incomplete upstream skill pack')
    root = destination / 'plugins' / NAME
    result, source_hashes = {}, {}
    for folder in ('skills', 'method', 'agents', 'assets', 'scripts', 'rules', 'commands'):
        for file in sorted((source / folder).rglob('*')):
            if file.is_symlink():
                raise ValueError('Symlink in source: ' + str(file))
            if not file.is_file() or '__pycache__' in file.parts or file.suffix == '.pyc':
                continue
            rel = file.relative_to(source)
            raw = file.read_bytes()
            source_hashes[rel.as_posix()] = hashlib.sha256(raw).hexdigest()
            if rel.parts[0] == 'skills' and file.name == 'SKILL.md':
                text = re.sub(
                    r'Precedence of the ROOT:.*?packaged copy `\$\{CLAUDE_PLUGIN_ROOT\}/method`\.',
                    lambda _: f'ROOT for this Codex installation: `{root.as_posix()}/method`.',
                    raw.decode('utf-8'), flags=re.S)
                text = text.replace('${CLAUDE_PLUGIN_ROOT}', root.as_posix())
                text = text.replace('$ARGUMENTS', "the operator's current request in this Codex chat")
                if '${user_config.' in text or '${CLAUDE_PLUGIN_ROOT}' in text:
                    raise ValueError('Unresolved skill variable: ' + str(rel))
                raw = text.encode('utf-8')
            result[Path('plugins') / NAME / rel] = raw
    for relative in ('AGENTS.md', 'METHODOLOGY.md', 'RULES.md', 'INDEX.md',
                     'docs/production-workflow/SESSION-MEMORY.md'):
        if Path('plugins') / NAME / 'method' / relative not in result:
            raise ValueError('Missing packaged contract: ' + relative)
    native = {k: meta[k] for k in ('name', 'description', 'author', 'repository', 'license') if k in meta}
    native.update(version=meta['version'] + '-codex.' + ADAPTER_VERSION, skills='./skills/')
    result[Path('plugins') / NAME / '.codex-plugin/plugin.json'] = encode(native)
    result[Path('.agents/plugins/marketplace.json')] = encode({'name': MARKETPLACE, 'plugins': [
        {'name': NAME, 'source': {'source': 'local', 'path': './plugins/' + NAME},
         'policy': {'installation': 'AVAILABLE', 'authentication': 'ON_USE'}, 'category': 'Productivity'}]})
    receipt = {'adapter_version': ADAPTER_VERSION, 'upstream_version': meta['version'],
               'source': str(source), 'destination': str(destination),
               'skills': [p.parent.name for p in skills], 'source_sha256': source_hashes,
               'output_sha256': {p.as_posix(): hashlib.sha256(b).hexdigest() for p,b in result.items()}}
    result[Path('build-receipt.json')] = encode(receipt)
    return result, receipt


def build(source, destination):
    destination = destination.resolve()
    files, receipt = payload(source, destination)
    if destination.exists():
        actual = {p.relative_to(destination): p.read_bytes() for p in destination.rglob('*') if p.is_file()}
        if actual != files:
            raise ValueError('Destination differs; preserve it and choose a new --output directory')
        return receipt
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Private staging is a direct child of the requested parent, never a user tree.
    with tempfile.TemporaryDirectory(prefix='smard-codex-', dir=destination.parent) as temporary:
        staged = Path(temporary) / 'marketplace'
        for rel, raw in files.items():
            target = staged / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        staged.rename(destination)
    return receipt


def install(destination, runner=subprocess.run, codex='codex'):
    commands = [[codex, 'plugin', 'marketplace', 'add', str(destination), '--json'],
                [codex, 'plugin', 'add', NAME + '@' + MARKETPLACE, '--json'],
                [codex, 'plugin', 'list', '--json']]
    receipts = []
    for command in commands:
        response = runner(command, check=True, capture_output=True, text=True, encoding='utf-8')
        receipts.append(json.loads(response.stdout))
    if not any(p.get('pluginId') == NAME + '@' + MARKETPLACE and p.get('installed') and p.get('enabled')
               for p in receipts[-1].get('installed', [])):
        raise RuntimeError('Codex did not confirm the plugin installed and enabled')
    return receipts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='Persistent marketplace directory; keep after installation')
    parser.add_argument('--install', action='store_true', help='Register and install through Codex CLI')
    args = parser.parse_args()
    meta = read_manifest(SOURCE)
    codex_home = Path(os.environ.get('CODEX_HOME') or Path.home() / '.codex')
    destination = args.output or codex_home / 'plugins/local' / f'{NAME}-{meta["version"]}-codex.{ADAPTER_VERSION}'
    receipt = build(SOURCE, destination)
    result = {'marketplace': MARKETPLACE, 'path': str(destination.resolve()),
              'skills': receipt['skills'], 'upstream_version': meta['version']}
    if args.install:
        executable = shutil.which('codex')
        if not executable:
            raise SystemExit('Codex CLI is required for --install; the package was built successfully')
        try:
            result['codex_receipts'] = install(destination.resolve(), codex=executable)
        except subprocess.CalledProcessError as exc:
            raise SystemExit(f'Codex registration failed (exit {exc.returncode}): {(exc.stderr or "").strip()}') from None
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
