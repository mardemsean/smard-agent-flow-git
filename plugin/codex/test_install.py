import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('adapter', Path(__file__).with_name('install.py'))
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name) / 'marketplace with spaces'

    def test_all_skills_and_resources_are_carried(self):
        receipt = adapter.build(adapter.SOURCE, self.output)
        self.assertEqual(len(receipt['skills']), 12)
        root = self.output / 'plugins/smard-agent-flow'
        self.assertTrue((root / 'skills/coordinate/assets/situation.schema.json').exists())
        self.assertTrue((root / 'skills/dont-speak-alien/reference/ste-rules.md').exists())
        self.assertEqual((root / 'method/RULES.md').read_bytes(), (adapter.SOURCE / 'method/RULES.md').read_bytes())

    def test_native_manifest_and_resolved_paths(self):
        adapter.build(adapter.SOURCE, self.output)
        root = self.output / 'plugins/smard-agent-flow'
        native = json.loads((root / '.codex-plugin/plugin.json').read_text())
        self.assertEqual(native['skills'], './skills/')
        self.assertNotIn('hooks', native)
        for skill in (root / 'skills').glob('*/SKILL.md'):
            text = skill.read_text(encoding='utf-8')
            self.assertNotIn('${CLAUDE_PLUGIN_ROOT}', text)
            self.assertNotIn('${user_config.', text)
            self.assertNotIn('$ARGUMENTS', text)
        self.assertIn(root.resolve().as_posix() + '/method', (root / 'skills/handoff/SKILL.md').read_text(encoding='utf-8'))

    def test_repeated_build_is_idempotent(self):
        first = adapter.build(adapter.SOURCE, self.output)
        self.assertEqual(first, adapter.build(adapter.SOURCE, self.output))

    def test_existing_different_destination_is_not_overwritten(self):
        self.output.mkdir(); marker = self.output / 'keep.txt'; marker.write_text('operator data')
        with self.assertRaises(ValueError): adapter.build(adapter.SOURCE, self.output)
        self.assertEqual(marker.read_text(), 'operator data')

    def test_source_overlap_rejected(self):
        with self.assertRaises(ValueError): adapter.payload(adapter.SOURCE, adapter.SOURCE / 'generated')

    def test_install_uses_native_cli_and_checks_enabled_state(self):
        calls = []
        def runner(argv, **kw):
            calls.append(argv)
            response = {'installed': [{'pluginId': 'smard-agent-flow@smard-agent-flow-local', 'installed': True, 'enabled': True}]} if len(calls) == 3 else {}
            return subprocess.CompletedProcess(argv, 0, json.dumps(response), '')
        adapter.install(self.output, runner)
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0][4], str(self.output))

    def test_failed_registration_stops_before_install(self):
        calls = []
        def runner(argv, **kw):
            calls.append(argv); raise subprocess.CalledProcessError(1, argv)
        with self.assertRaises(subprocess.CalledProcessError): adapter.install(self.output, runner)
        self.assertEqual(len(calls), 1)

    def test_disabled_plugin_is_not_reported_installed(self):
        def runner(argv, **kw): return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
        with self.assertRaises(RuntimeError): adapter.install(self.output, runner)


if __name__ == '__main__': unittest.main()
