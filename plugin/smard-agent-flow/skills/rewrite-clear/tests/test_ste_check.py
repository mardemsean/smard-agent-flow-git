#!/usr/bin/env python3
"""Cross-platform regression suite for scripts/ste_check.py (61 cases, Win32 & POSIX)."""
from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

FIXTURES: dict[str, str] = {'align.en.md': '# Replace the filter\n'
                '\n'
                'The filter cleans the water, the pump, etc. The pump moves 2.5 liters.\n'
                '\n'
                '1. Remove the cover.\n'
                '2. Install the new filter in the housing.\n'
                '\n'
                'Note: The cover has 4 screws.\n',
 'align.pt.md': '# Substitua o filtro\n'
                '\n'
                'O filtro limpa a água, a bomba, etc. A bomba move 2.5 litros.\n'
                '\n'
                '1. Remova a tampa.\n'
                '2. Instale o novo filtro no alojamento.\n'
                '\n'
                'Nota: A tampa tem 4 parafusos.\n',
 'auto.ordinal.md': 'Then connect the pump to the motor with the hose that you got from the shop '
                    'on the day when the engine was new.\n'
                    '\n'
                    'Second, connect the pump to the motor with the hose that you got from the '
                    'shop on the day when the engine was new.\n',
 'exempt.code.md': "Run `rm -rf /tmp/x; don't` to clean the area.\n"
                   '\n'
                   '```bash\n'
                   'cd a/b; echo "don\'t" && running\n'
                   '```\n'
                   '\n'
                   'Read the file docs/guide.md for details.\n'
                   '\n'
                   'The site http://example.com/a/b has the details.\n',
 'exempt.pathpunct.md': 'The files live in plugin/smard-agent-flow/, in docs/guide.md and in '
                        'src/main_x.py.\n'
                        '\n'
                        'The list is in (docs/a-b/c.md).\n'
                        '\n'
                        'The tool is in ~/bin/x, not in /usr/bin.\n',
 'exempt.quoted.md': 'The last bullet says "deactivation is disabling plus renaming; it is done: '
                     'and/or not".\n'
                     '\n'
                     'The text "the pump has been running" is not a rule.\n',
 'fail.colon-list.md': 'Files: a, b and c.\n',
 'fail.colon-verb-label.md': 'Connect the pump: now.\n',
 'fail.colon-verb-label2.md': 'Deploy the server: now.\n',
 'fail.colon.md': 'The pump has 2 parts: a motor and a fan.\n',
 'fail.contraction.md': "Don't touch the pump.\n",
 'fail.have.md': 'The pump has stopped.\n',
 'fail.ing.md': '1. Open the valve for the cooling system.\n',
 'fail.label.md': 'Turn off the pump.\n'
                  'Caution: The motor is hot.\n'
                  '\n'
                  'The pump stops. Warning: Do not touch the motor.\n',
 'fail.latin.md': 'The pump has tools, e.g. a wrench.\n',
 'fail.length-desc.md': 'The pump moves the water from the tank to the filter and then the filter '
                        'cleans the water before the water goes to the main pipe of the plant.\n',
 'fail.length-proc.md': '1. Remove the cover from the housing with the tool that you have in the '
                        'box by the door of the big shop.\n',
 'fail.list.md': 'Use these tools:\n\n- a wrench\n- A clean cloth\n',
 'fail.makesure.md': '1. Make sure the pump is off.\n',
 'fail.note-command.md': 'Note: Remove the cover first.\n',
 'fail.paragraph.md': 'The pump has a motor. The motor turns a shaft. The shaft turns a fan. The '
                      'fan moves the air. The air cools the pump. The pump stays cold. The cold '
                      'pump works well.\n',
 'fail.paren.md': '1. Remove the cover (the red one).\n',
 'fail.passive.md': '1. Make sure that the cover is removed.\n',
 'fail.pronoun.md': 'The operator turns the key when he starts the pump.\n',
 'fail.semicolon.md': 'The pump stops; the motor stops.\n',
 'fail.slash-words.md': 'Connect the input/output-file and the pump.\n'
                        '\n'
                        'Use the pump and/or the motor.\n',
 'fail.slash.md': 'Connect the pump and/or the motor.\n',
 'fail.two-instr.md': '1. Remove the cover and clean the seat.\n',
 'info.cluster.md': 'The pump motor control unit stops.\n',
 'info.numword.md': 'The pump has three parts.\n',
 'info.passive-desc.md': 'The cover is removed after use.\n',
 'misalign.pt.md': '# Substitua o filtro\n'
                   '\n'
                   'O filtro limpa a água, a bomba, etc. e a bomba move 2.5 litros.\n'
                   '\n'
                   '1. Remova a tampa.\n'
                   '2. Instale o novo filtro no alojamento.\n'
                   '\n'
                   'Nota: A tampa tem 4 parafusos.\n'
                   '\n'
                   'Um parágrafo extra.\n',
 'pass.colon-quote.md': 'The last bullet says: "the pump is ready".\n'
                        '\n'
                        'The new case is: `no block`.\n',
 'pass.labels.md': 'Commit: b4fadb2.\n'
                   '\n'
                   'Clone: <repo-path>.\n'
                   '\n'
                   '1. Critical. Subject: disable semantics.\n'
                   '\n'
                   '- Session ids: a b c.\n'
                   '- Host: the server.\n',
 'pass.note-subject.md': 'Note: the valve is open.\n\nSubject: disable semantics.\n',
 'pass.quote-length.md': 'Step 1 now ends with a new rule. The rule reads "If the quoted name is '
                         'not this one, record the quote, write nothing, and report. This skill '
                         'never writes a card or message for another one."\n'
                         '\n'
                         'Read the rule "Remove the cover, and remove the pump, and send the '
                         'quote. Then stop now." Stop.\n'
                         '\n'
                         'The note reads "the old pump has a crack in the case and the seal is '
                         'worn out at the top end" on the tag.\n',
 'pass.quote-multiline.md': 'Use the "pump has been\nrunning; it is hot" label for the test.\n',
 'pass.url-ing-and-quoted-safety.md': 'Open https://example.com/running/status to read the report.\n'
                                      '\n'
                                      'The literal "Warning: stop" appears on the display.\n'
                                      '\n'
                                      'The status is "Stop." when the flag equals zero.\n',
 'align.kind.en.md': '- Copy the file.\n',
 'align.kind.pt.md': 'Copie o arquivo.\n',
 'fail.have-irreg.md': 'The engineer has made a copy of the report.\n',
 'fail.pronoun-her.md': 'Give her the tool before she starts the test.\n',
 'align.order.en.md': '1. Remove the cover.\n2. Clean the filter.\n',
 'align.order.pt.md': '2. Limpe o filtro.\n1. Remova a tampa.\n',
 'pass.quote-sent-split.md': '"Stop the pump." Check the valve.\n',
 'fail.passive-short.md': '1. Make sure that the file is read and the value is set.\n',
 'fail.have-short.md': 'The operator has used the tool and has put it back.\n',
 'pass.desc-list-22w.md': 'System parts:\n\n- The main pump housing holds 4 bolts that keep the upper flange tight on the frame at normal pressure in the plant.\n',
 'fail.proc-list-22w.md': 'Steps:\n\n- Remove the 4 bolts that keep the upper flange tight on the main pump housing before you clean the filter in the plant.\n',
 'fail.fence4.md': '````md\n```sh\necho ok\n```\n````\n\nDon\'t touch the hot pump.\n',
 'pass.ste.md': '# Replace the filter\n'
                '\n'
                '## Tools\n'
                '\n'
                'Use these tools:\n'
                '\n'
                '- A flat screwdriver.\n'
                '- A clean cloth.\n'
                '\n'
                '## Procedure\n'
                '\n'
                'Before you start, turn off the pump.\n'
                '\n'
                '1. Remove the 4 screws from the cover.\n'
                '2. Lift the cover off the housing.\n'
                '3. Pull out the old filter.\n'
                '4. Install the new filter in the housing.\n'
                '5. Run `pump --status` to see the result.\n'
                '6. If the pump leaks, stop it.\n'
                '\n'
                'WARNING: Do not touch the pump when it is hot.\n'
                '\n'
                'Note: The pump has a thermal switch.\n'
                '\n'
                '## Description\n'
                '\n'
                'The filter removes dirt from the water. The pump moves the water through the '
                'filter. A clean filter gives a high flow rate.\n'
                '\n'
                '```sh\n'
                "# Code blocks are exempt: don't; use a/b and running things (many words in one "
                'very long line to break any length limit that would apply here)\n'
                '```\n'}

CASES: list[tuple[str, int, str, list[str]]] = [('pass-clean', 0, 'errors=0 info=0 sentences=', ['{FX}/pass.ste.md']),
 ('exempt-code', 0, 'errors=0 info=0', ['{FX}/exempt.code.md']),
 ('len-procedural', 1, ' 5\\.1 error', ['{FX}/fail.length-proc.md']),
 ('len-descriptive', 1, ' 6\\.3 error', ['{FX}/fail.length-desc.md']),
 ('paragraph-7', 1, ' 6\\.6 error', ['{FX}/fail.paragraph.md']),
 ('paragraph-count', 1, 'sentences=7', ['{FX}/fail.paragraph.md']),
 ('two-instructions', 1, ' 5\\.2 error', ['{FX}/fail.two-instr.md']),
 ('ing-form', 1, ' 3\\.5 error', ['{FX}/fail.ing.md']),
 ('ing-allow', 0, 'errors=0', ['{FX}/fail.ing.md', '--allow', 'cooling,foo']),
 ('passive-proc', 1, ' 3\\.6 error', ['{FX}/fail.passive.md']),
 ('contraction', 1, ' 4\\.2a error', ['{FX}/fail.contraction.md']),
 ('slash', 1, ' SLASH error', ['{FX}/fail.slash.md']),
 ('semicolon', 1, ' 8\\.1 error', ['{FX}/fail.semicolon.md']),
 ('colon', 1, ' COLON error', ['{FX}/fail.colon.md']),
 ('paren-proc', 1, ' PAREN error', ['{FX}/fail.paren.md']),
 ('label-own-par', 1, ' SAFETY error', ['{FX}/fail.label.md']),
 ('note-command', 1, ' 5\\.5 error', ['{FX}/fail.note-command.md']),
 ('latin-abbrev', 1, ' GR-6 error', ['{FX}/fail.latin.md']),
 ('list-layout', 1, ' 4\\.3a error', ['{FX}/fail.list.md']),
 ('list-last-period', 1, ' 4\\.3b error', ['{FX}/fail.list.md']),
 ('have-participle', 1, ' 3\\.2a error', ['{FX}/fail.have.md']),
 ('make-sure-that', 1, ' GR-1 error', ['{FX}/fail.makesure.md']),
 ('pronoun-he', 1, ' GR-3 error', ['{FX}/fail.pronoun.md']),
 ('path-punct', 0, 'errors=0', ['{FX}/exempt.pathpunct.md']),
 ('slash-still-flag', 1, ' SLASH error', ['{FX}/fail.slash.md']),
 ('labels-ok', 0, 'errors=0', ['{FX}/pass.labels.md']),
 ('colon-still-flag', 1, ' COLON error', ['{FX}/fail.colon.md']),
 ('quote-one-word', 0, 'errors=0', ['{FX}/pass.quote-length.md']),
 ('quoted-exempt', 0, 'errors=0', ['{FX}/exempt.quoted.md']),
 ('auto-ordinal-proc', 1, ' 5\\.1 error', ['{FX}/auto.ordinal.md', '--mode', 'auto']),
 ('colon-quote-ok', 0, 'errors=0', ['{FX}/pass.colon-quote.md']),
 ('colon-verb-label', 1, ' COLON error', ['{FX}/fail.colon-verb-label.md']),
 ('colon-inline-list', 1, ' COLON error', ['{FX}/fail.colon-list.md']),
 ('colon-verb-label2', 1, ' COLON error', ['{FX}/fail.colon-verb-label2.md']),
 ('colon-note-subject', 0, 'errors=0', ['{FX}/pass.note-subject.md']),
 ('quote-multiline', 0, 'errors=0', ['{FX}/pass.quote-multiline.md']),
 ('slash-words', 1, ' SLASH error', ['{FX}/fail.slash-words.md']),
 ('info-numword', 0, ' NUM info', ['{FX}/info.numword.md']),
 ('info-cluster', 0, ' 2\\.1 info', ['{FX}/info.cluster.md']),
 ('info-passive-desc', 0, ' 3\\.6 info', ['{FX}/info.passive-desc.md']),
 ('mode-descriptive', 0, 'errors=0', ['{FX}/fail.length-proc.md', '--mode', 'descriptive']),
 ('mode-procedural', 1, ' 5\\.1 error', ['{FX}/fail.length-desc.md', '--mode', 'procedural']),
 ('json-output', 1, '"rule": "5\\.1"', ['{FX}/fail.length-proc.md', '--json']),
 ('align-ok', 0, 'aligned', ['--align', '{FX}/align.en.md', '{FX}/align.pt.md']),
 ('align-bad-par',
  1,
  'paragraphs: en=5 pt=6',
  ['--align', '{FX}/align.en.md', '{FX}/misalign.pt.md']),
 ('align-bad-sent',
  1,
  'paragraph 2: sentences en=2 pt=1',
  ['--align', '{FX}/align.en.md', '{FX}/misalign.pt.md']),
 ('usage-none', 2, 'usage:', []),
 ('usage-bad-mode', 2, 'usage:', ['{FX}/pass.ste.md', '--mode', 'nonsense']),
 ('usage-align-one', 2, 'usage:', ['--align', '{FX}/align.en.md']),
 ('io-missing', 2, 'ste_check: cannot read', ['{FX}/does-not-exist.md']),
 ('exempt-url-ing-and-quoted-safety', 0, 'errors=0 info=0 sentences=3', ['{FX}/pass.url-ing-and-quoted-safety.md']),
 ('align-bad-kind', 1, 'paragraph 1: kind en=list pt=para', ['--align', '{FX}/align.kind.en.md', '{FX}/align.kind.pt.md']),
 ('have-irregular', 1, ' 3\\.2a error', ['{FX}/fail.have-irreg.md']),
 ('pronoun-her', 1, ' GR-3 error', ['{FX}/fail.pronoun-her.md']),
 ('align-bad-marker', 1, 'paragraph 1: marker en=1 pt=2', ['--align', '{FX}/align.order.en.md', '{FX}/align.order.pt.md']),
 ('quote-sent-split', 0, 'errors=0 info=0 sentences=2', ['{FX}/pass.quote-sent-split.md']),
 ('passive-short-irreg', 1, ' 3\\.6 error', ['{FX}/fail.passive-short.md']),
 ('have-short-irreg', 1, ' 3\\.2a error', ['{FX}/fail.have-short.md']),
 ('desc-list-22w', 0, 'errors=0', ['{FX}/pass.desc-list-22w.md', '--mode', 'auto']),
 ('proc-list-22w', 1, ' 5\\.1 error', ['{FX}/fail.proc-list-22w.md', '--mode', 'auto']),
 ('four-backtick-fence', 1, ' 4\\.2a error', ['{FX}/fail.fence4.md'])]

class SteCheckRegressionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="ste_fx_")
        cls.fx_dir = Path(cls._tmp.name)
        for name, body in FIXTURES.items():
            (cls.fx_dir / name).write_text(body, encoding="utf-8", newline="\n")
        cls.chk = Path(__file__).resolve().parents[1] / "scripts" / "ste_check.py"
        if not cls.chk.is_file():
            raise FileNotFoundError(f"Required STE checker script not found at {cls.chk}")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_all_ste_cases(self) -> None:
        for name, want_rc, pattern, raw_args in CASES:
            with self.subTest(case=name):
                args = [a.replace("{FX}", str(self.fx_dir)) for a in raw_args]
                proc = subprocess.run(
                    [sys.executable, "-I", "-B", str(self.chk), *args],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                combined = (proc.stdout or "") + (proc.stderr or "")
                self.assertEqual(proc.returncode, want_rc, f"{name}: rc={proc.returncode} want={want_rc}\n{combined}")
                if pattern != "-":
                    self.assertRegex(combined, re.compile(pattern), f"{name}: missing {pattern!r} in:\n{combined}")

if __name__ == "__main__":
    unittest.main(verbosity=2)
