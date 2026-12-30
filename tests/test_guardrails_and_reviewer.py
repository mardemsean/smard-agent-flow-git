"""Comprehensive positive & negative test suite for v0.7.0 deterministic guardrails, dual Codex reviewer, Spec Governor FTS5, and bootstrapper."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
SPEC_GOV_DIR = ROOT / "spec_governor"
_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == "nt" and (getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR):
        return True
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc):
        try:
            if is_junc():
                return True
        except OSError:
            return True
    return False


def _load_local_module(module_name: str, file_path: Path) -> ModuleType:
    if _is_reparse_or_symlink(file_path.parent) or _is_reparse_or_symlink(file_path) or not file_path.is_file():
        raise RuntimeError(f"Refusing to load missing or symlinked module: {file_path}")
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to build module spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


build_templates_v2 = _load_local_module("build_templates_v2", SCRIPTS_DIR / "build_templates_v2.py")
check_guardrails = _load_local_module("check_guardrails", SCRIPTS_DIR / "check_guardrails.py")
dual_reviewer = _load_local_module("dual_reviewer", SCRIPTS_DIR / "dual_reviewer.py")
sg_indexer = _load_local_module("indexer", SPEC_GOV_DIR / "indexer.py")
sg_resolve = _load_local_module("resolve", SPEC_GOV_DIR / "resolve.py")

_REPO_SCOPED_GIT_ENV_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_PREFIX",
    "GIT_SUPER_PREFIX",
)


def _isolated_git_env(repo: Path) -> dict[str, str]:
    env = check_guardrails.trusted_subproc_env(repo)
    for var in _REPO_SCOPED_GIT_ENV_VARS:
        env.pop(var, None)
    return env


def _git_test(repo: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    git_bin = check_guardrails._git_bin(ROOT)
    return subprocess.run(
        [git_bin, *args],
        cwd=str(repo),
        env=_isolated_git_env(repo),
        check=True,
        capture_output=True,
    )


def _init_temp_git_repo(repo: Path) -> None:
    _git_test(repo, ["init", "-b", "main"])
    _git_test(repo, ["config", "user.name", "Test Bot"])
    _git_test(repo, ["config", "user.email", "bot@example.org"])


class TestDeterministicGuardrailsAndPipeline(unittest.TestCase):
    def test_build_templates_preserves_unrelated_custom_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "templates-v2"
            out.mkdir(parents=True, exist_ok=True)
            custom = out / "CUSTOM-NOTES.md"
            custom.write_text("# Operator custom note\n", encoding="utf-8")
            build_templates_v2.main(out_dir=out)
            self.assertTrue(custom.is_file(), "Custom Markdown file must not be unlinked by generator")
            self.assertEqual(custom.read_text(encoding="utf-8"), "# Operator custom note\n")
            self.assertEqual(len(list(out.glob("*.md"))), 26)

    def test_spec_governor_sqlite_fts5_dotpath_inline_comments_and_template_named_adr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "docs" / "decisions").mkdir(parents=True)
            (repo / "spec_governor").mkdir(parents=True)
            cat_src = SPEC_GOV_DIR / "catalog.json"
            self.assertFalse(_is_reparse_or_symlink(cat_src))
            (repo / "spec_governor" / "catalog.json").write_bytes(cat_src.read_bytes())
            (repo / "docs" / "decisions" / "ADR-042-template-engine.md").write_text(
                "# ADR-042: Template Engine\n\nStatus: <!-- Superseded --> Accepted\n\n## 2. Decision\nFail closed.\n\n### Applies To\n- `.githooks/**`\n",
                encoding="utf-8",
            )
            (repo / "docs" / "decisions" / "ADR-TEMPLATE.md").write_text(
                "# Starter Template\n\nStatus: Proposed\n",
                encoding="utf-8",
            )
            idx_res = sg_indexer.build_index(
                repo_root=repo,
                catalog_path=repo / "spec_governor" / "catalog.json",
                db_path=repo / "spec_governor" / "index.db",
            )
            self.assertEqual(idx_res["status"], "INDEXED")
            self.assertEqual(idx_res["adrs"], 1)
            self.assertGreaterEqual(idx_res["engines"], 4)

            hit = sg_resolve.resolve_context(repo_root=repo, target_path=".githooks/pre-push", domain="security")
            self.assertEqual(hit["status"], "RESOLVED")
            self.assertEqual(len(hit["applicable_adrs"]), 1)
            self.assertEqual(hit["applicable_adrs"][0]["id"], "ADR-042")
            self.assertIsNotNone(hit["winner"])

            self.assertTrue(sg_resolve._matches_any_glob("src/app.py", ["src/*.py"]))
            self.assertFalse(sg_resolve._matches_any_glob("src/sub/app.py", ["src/*.py"]))
            self.assertTrue(sg_resolve._matches_any_glob("src/app.py", ["src/**/*.py"]))
            self.assertTrue(sg_resolve._matches_any_glob("src/sub/app.py", ["src/**/*.py"]))
            self.assertFalse(sg_resolve._matches_any_glob("src/app.py\n", ["src/*.py"]))
            with self.assertRaises(ValueError):
                sg_resolve._normalize_posix_relpath("src/app.py:ads", allow_glob=False)
            with self.assertRaises(ValueError):
                sg_indexer._strict_json_loads('{"a": 1, "a": 2}', "dup")

            (repo / "docs" / "decisions" / "ADR-042-collision.md").write_text(
                "# ADR-042: Duplicate\n\nStatus: Proposed\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                sg_indexer.build_index(repo_root=repo)

            miss = sg_resolve.resolve_context(repo_root=repo, domain="nonexistent-domain-xyz")
            self.assertEqual(miss["status"], "UNSATISFIABLE")
            self.assertIsNone(miss["winner"])

            # Punctuation-only FTS5 queries must yield UNSATISFIABLE cleanly without OperationalError
            for punct_q in ("!!!", "*", "---", "___"):
                p_res = sg_resolve.resolve_context(repo_root=repo, query=punct_q)
                self.assertEqual(p_res["status"], "UNSATISFIABLE")
                self.assertIsNone(p_res["winner"])

            # CRLF frontmatter status must be parsed accurately rather than falling back to Proposed
            (repo / "docs" / "decisions" / "ADR-042-collision.md").unlink()
            (repo / "docs" / "decisions" / "ADR-043-crlf-frontmatter.md").write_bytes(
                b'---\r\nstatus: Accepted\r\napplies_to: [".githooks/**"]\r\n---\r\n# ADR-043: CRLF Frontmatter\r\n\r\n## Decision\r\nKeep CRLF frontmatter working.\r\n'
            )
            idx_crlf = sg_indexer.build_index(
                repo_root=repo,
                catalog_path=repo / "spec_governor" / "catalog.json",
                db_path=repo / "spec_governor" / "index.db",
            )
            self.assertEqual(idx_crlf["adrs"], 2)
            hit_crlf = sg_resolve.resolve_context(repo_root=repo, target_path=".githooks/pre-commit", domain="security")
            self.assertEqual([a["id"] for a in hit_crlf["applicable_adrs"]], ["ADR-042", "ADR-043"])

    def test_guardrails_blocks_txt_protected_deletion_ledger_mutation_bom_and_oversized_pr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(repo)
            (repo / "docs" / "decisions").mkdir(parents=True)
            (repo / "docs" / "decisions" / "ADR-001-core.md").write_text("# ADR-001\nStatus: Accepted\n", encoding="utf-8")
            (repo / "BUG-TRIAGE-LEDGER.md").write_text(
                "# Ledger\n| `EV-0001` | `DEF-001` | original verdict |\n",
                encoding="utf-8",
            )
            (repo / "upstream_manifest.json").write_text(
                json.dumps({"adapters": [{"path": "adapter_mod.py", "max_loc": 5, "required_import": "json"}]}),
                encoding="utf-8",
            )
            (repo / "adapter_mod.py").write_text("import json\nx = 1\n", encoding="utf-8")
            (repo / ".smard-guardrails.json").write_text(
                json.dumps(
                    {
                        "base_branch": "main",
                        "micro_pr": {"max_reviewable_files": 2, "max_changed_lines": 50},
                        "protected_paths": ["docs/decisions/ADR-"],
                        "append_only_ledgers": [{"path": "BUG-TRIAGE-LEDGER.md", "row_id_pattern": r"\bEV-\d{4}\b"}],
                    }
                ),
                encoding="utf-8",
            )
            _git_test(repo, ["add", "."])
            _git_test(repo, ["commit", "-m", "chore: seed baseline"])

            # Verify commit on main without origin/main diffs against HEAD~1, not empty tree
            (repo / "setext_ok.md").write_text("Heading\n=======\n\nBody.\n", encoding="utf-8")
            _git_test(repo, ["add", "setext_ok.md"])
            _git_test(repo, ["commit", "-m", "docs: add valid setext heading"])
            ok_main, main_errs, main_metrics = check_guardrails.run_guardrails(repo_root=repo, mode="pre-push")
            self.assertTrue(ok_main, f"Unexpected main errors: {main_errs}")
            self.assertEqual(main_metrics["reviewable_files"], 1)

            _git_test(repo, ["checkout", "-b", "feat/bad-slice"])
            (repo / "notes.txt").write_text("forbidden txt", encoding="utf-8")
            (repo / ".smard-guardrails.json").write_text(
                json.dumps({"base_branch": "main", "protected_paths": [], "append_only_ledgers": []}),
                encoding="utf-8",
            )
            (repo / "SKILL.md").write_bytes(b"\xef\xbb\xbf# Root skill with BOM\n")
            (repo / "bad_nan.json").write_text('{"x": NaN}\n', encoding="utf-8")
            (repo / "dup_key.json").write_text('{"x": 1, "x": 2}\n', encoding="utf-8")
            (repo / "flag_leak.md").write_text("CFLAGS=-I/" + "home/alice/include\n", encoding="utf-8")
            # Attempt to weaken baseline upstream_manifest.json by deleting adapter entry
            (repo / "upstream_manifest.json").write_text(json.dumps({"adapters": []}), encoding="utf-8")
            _git_test(repo, ["rm", "docs/decisions/ADR-001-core.md"])
            (repo / "BUG-TRIAGE-LEDGER.md").write_text(
                "# Ledger\n| `EV-0001` | `DEF-001` | rewritten history |\n",
                encoding="utf-8",
            )
            _git_test(repo, ["add", "."])

            ok, errors, _ = check_guardrails.run_guardrails(repo_root=repo, mode="pre-commit")
            self.assertFalse(ok)
            joined = "\n".join(errors)
            self.assertIn(".txt files are forbidden", joined)
            self.assertIn("deletion of protected artifact", joined)
            self.assertIn("historical rows were deleted, modified, or reordered", joined)
            self.assertIn("UTF-8 BOM is forbidden", joined)
            self.assertIn("Non-standard JSON constant", joined)
            self.assertIn("Duplicate JSON key", joined)
            self.assertIn("Linux personal home directory path", joined)
            self.assertIn("removing ratified baseline adapter entry", joined)

            # Windows-invalid Git relative paths must be blocked across all OS platforms
            for bad_rel in ("docs/CON.md", "docs/name./file.md", "docs/name /file.md", "docs/what?.md", "docs/LPT1.json"):
                self.assertIsNotNone(check_guardrails._validate_safe_git_relpath(bad_rel), f"Should reject {bad_rel}")

            # Uppercase .PY adapter in upstream_manifest.json must still trigger thin-adapter LOC/import verification
            (repo / "bad_adapter.PY").write_text("# missing required import\n", encoding="utf-8")
            (repo / "upstream_manifest.json").write_text(
                json.dumps({"adapters": [{"path": "tools/a.py", "max_loc": 100, "required_import": "json"}, {"path": "bad_adapter.PY", "max_loc": 10, "required_import": "smard_missing"}]}),
                encoding="utf-8",
            )
            _git_test(repo, ["add", "bad_adapter.PY", "upstream_manifest.json"])
            ok_up, errs_up, _ = check_guardrails.run_guardrails(repo_root=repo, mode="pre-commit")
            self.assertFalse(ok_up)
            self.assertIn("bad_adapter.PY: thin adapter missing exact absolute required_import='smard_missing'", "\n".join(errs_up))

            # No-BOM UTF-16LE containing non-ASCII U+4E00 plus ASCII B-drive path leak must still decode cleanly
            synthetic_ext = "B" + ":\\secret\\leak\\file.md"
            utf16_no_bom = ("\u4e00" + f"   See {synthetic_ext} for config\n").encode("utf-16-le")
            decoded_u16 = check_guardrails._try_decode_utf16_text(utf16_no_bom)
            self.assertIsNotNone(decoded_u16)
            self.assertIn(synthetic_ext, decoded_u16 or "")

            _git_test(repo, ["reset", "--hard", "main"])
            for i in range(3):
                (repo / f"mod_{i}.md").write_text(f"# Module {i}\n" + ("line\n" * 25), encoding="utf-8")
            _git_test(repo, ["add", "."])
            _git_test(repo, ["commit", "-m", "feat: exceed micro-pr ceiling"])

            ok_push, push_errs, metrics = check_guardrails.run_guardrails(repo_root=repo, mode="pre-push", base_ref="main")
            self.assertFalse(ok_push)
            self.assertEqual(metrics["reviewable_files"], 3)
            joined_push = "\n".join(push_errs)
            self.assertIn("reviewable files exceed ceiling of 2", joined_push)
            self.assertIn("changed reviewable lines exceed ceiling of 50", joined_push)

    def test_dual_codex_reviewer_parallel_pass_block_standalone_diff_and_receipt_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(repo)
            (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            _git_test(repo, ["add", "."])
            _git_test(repo, ["commit", "-m", "chore: init"])

            _git_test(repo, ["checkout", "-b", "feat/clean-change"])
            (repo / "app.py").write_text(
                "def add(a: int, b: int) -> int:\n    return int(a) + int(b)\n",
                encoding="utf-8",
            )
            _git_test(repo, ["add", "."])
            _git_test(repo, ["commit", "-m", "feat: coerce ints"])

            # Verify copied auth strips ambient OPENAI_API_KEY
            env_stripped = dual_reviewer._build_codex_env(
                repo_root=repo,
                codex_home_dir=repo,
                sandbox_dir=repo,
                base_env={"OPENAI_API_KEY": "sk-test", "CODEX_API_KEY": "ck-test", "PATH": ""},
                use_copied_auth=True,
            )
            self.assertNotIn("OPENAI_API_KEY", env_stripped)
            self.assertNotIn("CODEX_API_KEY", env_stripped)

            # Verify unhashable block_severities entry does not crash and P3 blocking prompt has no contradictory WARN P3 line
            sevs = dual_reviewer._effective_block_severities({"codex_reviewer": {"block_severities": [{"bad": 1}, "P3"]}})
            self.assertEqual(sevs, {"P0", "P1", "P2", "P3"})
            p3_prompt_code = dual_reviewer._build_reviewer_prompt("codex-code-reviewer", "pre-commit", 1, 1, "+x=1\n", sevs)
            p3_prompt_sec = dual_reviewer._build_reviewer_prompt("codex-security-reviewer", "pre-commit", 1, 1, "+x=1\n", sevs)
            self.assertIn('never return `"verdict": "WARN"`', p3_prompt_code)
            self.assertIn('never return `"verdict": "WARN"`', p3_prompt_sec)
            self.assertNotIn("non-blocking (`P3`)", p3_prompt_code)
            self.assertNotIn("non-blocking (`P3`)", p3_prompt_sec)

            seen_reviewers: list[str] = []

            def fake_pass_runner(rev_name: str, b_idx: int, patch: str) -> dict:
                seen_reviewers.append(rev_name)
                return {
                    "reviewer": rev_name,
                    "verdict": "PASS",
                    "summary": "Clean slice.",
                    "findings": [],
                }

            # Verify Muse copied auth strips ambient MUSE_API_KEY / META_API_KEY and Muse ultra effort is rejected
            muse_env_stripped = dual_reviewer._build_muse_env(
                repo_root=repo,
                muse_home_dir=repo,
                sandbox_dir=repo,
                base_env={"MUSE_API_KEY": "mk-test", "META_API_KEY": "mt-test", "PATH": ""},
                use_copied_auth=True,
            )
            self.assertNotIn("MUSE_API_KEY", muse_env_stripped)
            self.assertNotIn("META_API_KEY", muse_env_stripped)
            with self.assertRaises(ValueError):
                dual_reviewer._validate_model_and_effort("muse-sample-1.0", "ultra", provider="muse")

            # Verify public sanitized operator-local-env config resolves cleanly without hardcoded private slugs
            self.assertEqual(
                dual_reviewer._resolve_provider_model_effort(
                    {"reviewer_gate": {"provider": "operator-local-env", "model": "", "effort": "max"}},
                    allow_local_discovery=False,
                ),
                ("operator-local-env", "", "max"),
            )
            self.assertEqual(
                dual_reviewer._resolve_provider_model_effort(
                    {"reviewer_gate": {"provider": "operator-local-env", "model": "", "effort": "max"}},
                    provider="codex",
                    model="codex-sample-1.0",
                    allow_local_discovery=False,
                ),
                ("codex", "codex-sample-1.0", "max"),
            )

            ok, receipt = dual_reviewer.run_dual_review(
                repo_root=repo,
                stage="pre-push",
                base_ref="main",
                runner_fn=fake_pass_runner,
            )
            self.assertTrue(ok)
            self.assertEqual(sorted(seen_reviewers), ["codex-code-reviewer", "codex-security-reviewer"])
            self.assertEqual(receipt["provider"], "muse")
            self.assertEqual(receipt["model"], "muse-local-mock")
            self.assertEqual(receipt["effort"], "max")

            v_ok, _, _ = dual_reviewer.verify_existing_receipt(
                repo_root=repo,
                stage="pre-push",
                expected_provider="muse",
                expected_model="muse-local-mock",
                expected_effort="max",
                base_ref="main",
            )
            self.assertTrue(v_ok)

            # Secondary Codex provider remains selectable and verifiable
            ok_cx, rec_cx = dual_reviewer.run_dual_review(
                repo_root=repo,
                stage="pre-push",
                provider="codex",
                base_ref="main",
                runner_fn=fake_pass_runner,
            )
            self.assertTrue(ok_cx)
            self.assertEqual(rec_cx["provider"], "codex")
            self.assertEqual(rec_cx["model"], "codex-local-mock")
            v_cx_ok, _, _ = dual_reviewer.verify_existing_receipt(
                repo_root=repo,
                stage="pre-push",
                expected_provider="codex",
                expected_model="codex-local-mock",
                expected_effort="max",
                base_ref="main",
            )
            self.assertTrue(v_cx_ok)

            # Standalone diff with .db filename + zero-hunk empty/mode/binary entries must review text hunks without aborting
            standalone_diff = repo / "patch.diff"
            standalone_diff.write_text(
                "diff --git a/empty.md b/empty.md\nnew file mode 100644\nindex 0000000..e69de29\n"
                "diff --git a/logo.png b/logo.png\nindex 1111111..2222222 100644\nBinary files a/logo.png and b/logo.png differ\n"
                "--- a/schema.db\n+++ b/schema.db\n@@ -1 +1 @@\n-x = 1\n+x = 2\n",
                encoding="utf-8",
            )
            seen_standalone: list[str] = []

            def track_standalone(rev_name: str, b_idx: int, patch: str) -> dict:
                seen_standalone.append(rev_name)
                return {"reviewer": rev_name, "verdict": "PASS", "summary": "OK", "findings": []}

            ok_sd, sd_rec = dual_reviewer.run_dual_review(
                repo_root=repo,
                stage="pre-commit",
                diff_file=standalone_diff,
                runner_fn=track_standalone,
            )
            self.assertTrue(ok_sd)
            self.assertEqual(len(seen_standalone), 2)
            self.assertEqual(sd_rec["reviewed_files"], ["empty.md", "schema.db"])
            self.assertEqual(
                dual_reviewer.main(["--repo-root", str(repo), "--verify-receipt", "--diff-file", str(standalone_diff), "--json"]),
                1,
            )

            def fake_block_runner(rev_name: str, b_idx: int, patch: str) -> dict:
                if rev_name == "codex-security-reviewer":
                    return {
                        "reviewer": rev_name,
                        "verdict": "BLOCK",
                        "summary": "Shell injection.",
                        "findings": [
                            {
                                "severity": "P1",
                                "file": "app.py",
                                "line": 2,
                                "title": "Command injection",
                                "detail": "Unsanitized shell input.",
                                "suggested_fix": "Pass argv list.",
                            }
                        ],
                    }
                return {"reviewer": rev_name, "verdict": "PASS", "summary": "OK", "findings": []}

            ok_blk, blk_receipt = dual_reviewer.run_dual_review(
                repo_root=repo,
                stage="pre-push",
                base_ref="main",
                runner_fn=fake_block_runner,
            )
            self.assertFalse(ok_blk)
            self.assertEqual(blk_receipt["overall_verdict"], "BLOCK")

            jp, _ = dual_reviewer.receipt_paths(repo, "pre-push")
            tampered = json.loads(jp.read_text(encoding="utf-8"))
            tampered["overall_verdict"] = "PASS"
            tampered["blocking_count"] = 0
            jp.write_text(json.dumps(tampered), encoding="utf-8")
            v_tampered, _, _ = dual_reviewer.verify_existing_receipt(
                repo_root=repo,
                stage="pre-push",
                expected_model="muse-local-mock",
                expected_effort="max",
                base_ref="main",
            )
            self.assertFalse(v_tampered)

            ok_clean2, _ = dual_reviewer.run_dual_review(
                repo_root=repo,
                stage="pre-push",
                base_ref="main",
                runner_fn=fake_pass_runner,
            )
            self.assertTrue(ok_clean2)
            clean_rec = json.loads(jp.read_text(encoding="utf-8"))
            clean_rec["findings"] = [
                {
                    "reviewer": "codex-code-reviewer",
                    "severity": "P9",
                    "file": "app.py",
                    "line": 1,
                    "title": "Unknown severity",
                    "detail": "Invalid severity code.",
                    "suggested_fix": "Reject.",
                }
            ]
            jp.write_text(json.dumps(clean_rec), encoding="utf-8")
            v_invalid_sev, _, _ = dual_reviewer.verify_existing_receipt(
                repo_root=repo,
                stage="pre-push",
                expected_model="muse-local-mock",
                expected_effort="max",
                base_ref="main",
            )
            self.assertFalse(v_invalid_sev)

            smuggled_diff = (
                "diff --git a/app.py b/app.py\n"
                "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n"
                "+x = 'hello\u2028diff --git a/skip.png b/skip.png'\n"
                "+real_bug = eval(user_input)\n"
            )
            chunks = dual_reviewer._split_git_diff_by_file(smuggled_diff)
            self.assertEqual(len(chunks), 1)
            self.assertEqual(chunks[0][0], "app.py")
            self.assertIn("real_bug", chunks[0][1])

            # Unhashable JSON values in verdict/finding fields must raise ValueError / return False cleanly (not TypeError)
            with self.assertRaises(ValueError):
                dual_reviewer.validate_verdict_payload(
                    {"reviewer": ["codex-code-reviewer"], "verdict": "PASS", "summary": "bad", "findings": []}
                )
            self.assertFalse(
                dual_reviewer._is_valid_finding_entry(
                    {
                        "reviewer": ["codex-code-reviewer"],
                        "severity": {"bad": 1},
                        "file": "app.py",
                        "line": 1,
                        "title": "t",
                        "detail": "d",
                        "suggested_fix": "s",
                    },
                    require_reviewer=True,
                )
            )

            # GIT binary patch base85 with '=' and C-quoted paths + rename chunks + zero-hunk mode-only/empty patches must parse cleanly
            bin_diff = repo / "bin_and_rename.diff"
            bin_diff.write_text(
                'diff --git "a/caf\\303\\251 old.py" "b/caf\\303\\251 new.py"\n'
                "similarity index 90%\n"
                'rename from "caf\\303\\251 old.py"\n'
                'rename to "caf\\303\\251 new.py"\n'
                '--- "a/caf\\303\\251 old.py"\n'
                '+++ "b/caf\\303\\251 new.py"\n'
                "@@ -1 +1 @@\n-x = 1\n+x = 2\n"
                "diff --git a/pkg/__init__.py b/pkg/__init__.py\n"
                "new file mode 100644\n"
                "index 0000000..e69de29\n"
                "diff --git a/dir/a b/c.py b/dir/a b/c.py\n"
                "index 1111111..2222222 100644\n"
                "--- a/dir/a b/c.py\n"
                "+++ b/dir/a b/c.py\n"
                "@@ -1 +1 @@\n-a = 1\n+a = 2\n"
                "diff --git a/img.bin b/img.bin\n"
                "index 0000000..1111111 100644\n"
                "GIT binary patch\n"
                "literal 4\n"
                "LcmZQzU|<8=0000\n\n",
                encoding="utf-8",
            )
            parsed_br = dual_reviewer._split_git_diff_by_file(dual_reviewer._validate_and_read_diff_file(bin_diff))
            self.assertEqual([p for p, _ in parsed_br], ["café new.py", "pkg/__init__.py", "dir/a b/c.py", "img.bin"])
            self.assertIn("rename from", parsed_br[0][1])

            # Mode-only / empty-file diff-file sections remain reviewed (while truncated index-only or empty binary patches fail closed)
            ok_zero, z_rec = dual_reviewer.run_dual_review(
                repo_root=repo,
                stage="pre-commit",
                diff_file=bin_diff,
                runner_fn=track_standalone,
            )
            self.assertTrue(ok_zero)
            self.assertIn("pkg/__init__.py", z_rec["reviewed_files"])
            self.assertIn("dir/a b/c.py", z_rec["reviewed_files"])

            trunc_hdr = repo / "trunc_hdr.diff"
            trunc_hdr.write_text("diff --git a/x.py b/x.py\nindex 1111111..2222222 100644\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                dual_reviewer._validate_and_read_diff_file(trunc_hdr)

            empty_bin = repo / "empty_bin.diff"
            empty_bin.write_text("diff --git a/x.bin b/x.bin\nGIT binary patch\n\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                dual_reviewer._validate_and_read_diff_file(empty_bin)

            # Production Muse binary version ordering must select muse-bin-1.10.0.exe over muse-bin-1.9.0.exe
            chosen_muse = dual_reviewer._select_highest_muse_bin(
                [Path("muse-bin-1.9.0.exe"), Path("muse-bin-1.10.0.exe")]
            )
            self.assertEqual(chosen_muse.name, "muse-bin-1.10.0.exe")
            if os.name == "nt":
                ext_tmp = dual_reviewer._safe_external_temp_root(repo)
                with tempfile.TemporaryDirectory(prefix="smard-muse-ver-", dir=str(ext_tmp)) as mtd:
                    mp = Path(mtd)
                    (mp / "muse-bin-1.9.0.exe").write_bytes(b"")
                    (mp / "muse-bin-1.10.0.exe").write_bytes(b"")
                    old_path = os.environ.get("PATH", "")
                    try:
                        os.environ["PATH"] = str(mp)
                        self.assertEqual(Path(dual_reviewer.resolve_muse_argv_prefix(repo)[0]).name, "muse-bin-1.10.0.exe")
                    finally:
                        os.environ["PATH"] = old_path

    def test_bootstrap_deploys_checkers_chains_hooks_in_git_vault_and_rewrites_links(self) -> None:
        pwsh = check_guardrails.which_trusted_external(("pwsh.exe", "pwsh") if os.name == "nt" else ("pwsh",), repo_root=ROOT)
        if not pwsh:
            self.skipTest("PowerShell 7 not available")
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "fresh-product"
            target.mkdir(parents=True)
            _init_temp_git_repo(target)

            custom_hooks = target / ".custom-hooks"
            custom_hooks.mkdir()
            marker_out = target / "chained-hook-ran.md"
            quoted_marker = shlex.quote(marker_out.as_posix())
            ch_file = custom_hooks / "commit-msg"
            if os.name == "nt":
                ch_file.write_text(
                    f"#!/usr/bin/env python3\nfrom pathlib import Path\nPath({marker_out.as_posix()!r}).write_text('ran\\n', encoding='utf-8')\n",
                    encoding="utf-8",
                )
            else:
                ch_file.write_text(f"#!/bin/sh\nprintf 'ran\\n' > {quoted_marker}\nexit 0\n", encoding="utf-8")
            ch_file.chmod(ch_file.stat().st_mode | stat.S_IXUSR)
            _git_test(target, ["config", "--local", "core.hooksPath", ".custom-hooks"])

            (target / "TEMPLATES" / "v0.7.0").mkdir(parents=True)
            custom_tpl = target / "TEMPLATES" / "v0.7.0" / "01-INTENT.md"
            custom_tpl.write_text("# Customized Intent Template\n", encoding="utf-8")

            proc = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(SCRIPTS_DIR / "bootstrap-smard-repo.ps1"), "-TargetRepo", str(target)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=_isolated_git_env(target),
                check=True,
            )
            summary = json.loads(proc.stdout)
            self.assertEqual(summary["status"], "BOOTSTRAPPED")
            self.assertIn("01-INTENT.md", summary["preserved_templates"])
            self.assertEqual(summary["chained_hooks_dir"], ".custom-hooks")

            self.assertEqual(custom_tpl.read_text(encoding="utf-8"), "# Customized Intent Template\n")
            for rel in (
                "scripts/check_guardrails.py",
                "scripts/dual_reviewer.py",
                "scripts/run_git_hook.py",
                "spec_governor/indexer.py",
                "spec_governor/resolve.py",
                "tests/verify_templates_v2.py",
                ".github/workflows/pr-deterministic-gate.yml",
                ".githooks/pre-commit",
                ".githooks/pre-push",
                ".githooks/commit-msg",
                ".git/smard-hooks/chained-hooks.json",
                ".git/smard-hooks/runtime/run_git_hook.py",
                ".git/smard-hooks/runtime/check_guardrails.py",
                ".git/smard-hooks/runtime/dual_reviewer.py",
                ".git/smard-hooks/bin/pre-commit",
                ".git/smard-hooks/bin/pre-push",
                ".git/smard-hooks/bin/commit-msg",
                ".git/smard-hooks/legacy/previous-hooks-commit-msg.legacy",
            ):
                self.assertTrue((target / rel).is_file(), f"Bootstrap failed to deploy {rel}")

            hp_proc = _git_test(target, ["config", "--get", "core.hooksPath"])
            configured_hp = Path(hp_proc.stdout.decode("utf-8").strip()).resolve()
            self.assertEqual(configured_hp, (target / ".git" / "smard-hooks" / "bin").resolve())

            ch_file.write_text("#!/usr/bin/env python3\nraise SystemExit(99)\n" if os.name == "nt" else "#!/bin/sh\nexit 99\n", encoding="utf-8")

            subprocess.run(
                [
                    pwsh,
                    "-NoProfile",
                    "-File",
                    str(SCRIPTS_DIR / "bootstrap-smard-repo.ps1"),
                    "-TargetRepo",
                    str(target),
                    "-ForceOverwriteTemplates",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=_isolated_git_env(target),
                check=True,
            )
            tpl_ver = subprocess.run(
                [sys.executable, "-I", "-B", str(target / "tests" / "verify_templates_v2.py")],
                cwd=str(target),
                env=_isolated_git_env(target),
                capture_output=True,
                text=True,
            )
            self.assertEqual(tpl_ver.returncode, 0, f"Bootstrapped verify_templates_v2 failed: {tpl_ver.stderr}")

            self.assertFalse((target / ".githooks" / "chained-hooks.json").exists())
            hook_disp = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(target / ".git" / "smard-hooks" / "runtime" / "run_git_hook.py"),
                    "--repo-root",
                    str(target),
                    "commit-msg",
                    "COMMIT_EDITMSG",
                ],
                cwd=str(target),
                env=_isolated_git_env(target),
                capture_output=True,
                text=True,
            )
            self.assertEqual(hook_disp.returncode, 0, f"Chained commit-msg dispatch failed: {hook_disp.stderr}")
            self.assertTrue(marker_out.is_file(), "Preserved immutable commit-msg hook did not execute")

            ledger_txt = (target / "BUG-TRIAGE-LEDGER.md").read_text(encoding="utf-8")
            active_lines = [
                ln for ln in ledger_txt.splitlines() if ln.startswith("| `EV-0001`") or ln.startswith("- `ORACLE-001`")
            ]
            self.assertEqual(active_lines, [], f"Fabricated history rows leaked into starter ledger: {active_lines}")

            adr_starter = target / "docs" / "decisions" / "ADR-TEMPLATE.md"
            adr_txt = adr_starter.read_text(encoding="utf-8")
            self.assertIn("](../../TEMPLATES/v0.7.0/13-PREFLIGHT.md)", adr_txt)
            self.assertTrue((adr_starter.parent / "../../TEMPLATES/v0.7.0/13-PREFLIGHT.md").resolve().is_file())
            const_txt = (target / ".specify" / "memory" / "constitution.md").read_text(encoding="utf-8")
            self.assertIn("`check_guardrails.py`", const_txt)
            self.assertIn("`dual_reviewer.py`", const_txt)

            # Non-UTF-8 (UTF-16LE) customized template must be preserved by default and healed under -ForceOverwriteTemplates
            utf16_tpl = target / "TEMPLATES" / "v0.7.0" / "02-EXPLORATION.md"
            utf16_tpl.write_bytes(b"\xff\xfe" + "# UTF-16 Custom\n".encode("utf-16-le"))
            proc_pres = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(SCRIPTS_DIR / "bootstrap-smard-repo.ps1"), "-TargetRepo", str(target)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=_isolated_git_env(target),
                check=True,
            )
            self.assertIn("02-EXPLORATION.md", json.loads(proc_pres.stdout)["preserved_templates"])
            subprocess.run(
                [
                    pwsh,
                    "-NoProfile",
                    "-File",
                    str(SCRIPTS_DIR / "bootstrap-smard-repo.ps1"),
                    "-TargetRepo",
                    str(target),
                    "-ForceOverwriteTemplates",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=_isolated_git_env(target),
                check=True,
            )
            self.assertFalse(utf16_tpl.read_bytes().startswith(b"\xff\xfe"))

            hooks_only_repo = Path(td) / "method-repo"
            hooks_only_repo.mkdir(parents=True)
            _init_temp_git_repo(hooks_only_repo)
            subprocess.run(
                [
                    pwsh,
                    "-NoProfile",
                    "-File",
                    str(SCRIPTS_DIR / "bootstrap-smard-repo.ps1"),
                    "-TargetRepo",
                    str(hooks_only_repo),
                    "-HooksOnly",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=_isolated_git_env(hooks_only_repo),
                check=True,
            )
            self.assertTrue((hooks_only_repo / ".git" / "smard-hooks" / "runtime" / "run_git_hook.py").is_file())
            self.assertFalse((hooks_only_repo / "REQUIREMENT.md").exists())
            self.assertFalse((hooks_only_repo / "TEMPLATES").exists())


    def test_batch_cache_reuse_invalidation_and_partial_429_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(repo)
            (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
            (repo / "b.py").write_text("y = 1\n", encoding="utf-8")
            _git_test(repo, ["add", "a.py", "b.py"])
            _git_test(repo, ["commit", "-m", "base"])

            # Create 2 batches by exceeding MAX_BATCH_CHARS across 2 files
            big_a = "a = " + ("1 + " * 8000) + "0\n"
            big_b = "b = " + ("2 + " * 8000) + "0\n"
            (repo / "a.py").write_text(big_a, encoding="utf-8")
            (repo / "b.py").write_text(big_b, encoding="utf-8")
            _git_test(repo, ["add", "a.py", "b.py"])

            calls: list[tuple[str, int]] = []

            def partial_429_runner(reviewer: str, batch_idx: int, patch: str) -> dict[str, object]:
                calls.append((reviewer, batch_idx))
                if reviewer == "codex-code-reviewer" and batch_idx == 2:
                    raise RuntimeError("HTTP 429 Too Many Requests: window quota exceeded")
                if reviewer == "codex-security-reviewer" and batch_idx == 2:
                    return {
                        "reviewer": reviewer,
                        "verdict": "BLOCK",
                        "summary": "Found issue in batch 2.",
                        "findings": [
                            {
                                "severity": "P1",
                                "file": "b.py",
                                "line": 1,
                                "title": "Synthetic P1 in batch 2",
                                "detail": "Verify sibling BLOCK is not lost on 429.",
                                "suggested_fix": "Fix b.py.",
                            }
                        ],
                    }
                return {
                    "reviewer": reviewer,
                    "verdict": "PASS",
                    "summary": "Clean batch.",
                    "findings": [],
                }

            ok1, rec1 = dual_reviewer.run_dual_review(
                repo_root=repo,
                stage="pre-commit",
                provider="muse",
                model="muse-cache-test",
                effort="max",
                runner_fn=partial_429_runner,
                use_batch_cache=True,
            )
            self.assertFalse(ok1)
            self.assertEqual(len(calls), 4)
            titles = [f["title"] for f in rec1["findings"]]
            self.assertTrue(any("HTTP 429" in f["detail"] for f in rec1["findings"]))
            self.assertIn("Synthetic P1 in batch 2", titles)

            # Second run: batch 1 (code + security) was cached as PASS, so only batch 2 (2 tasks) re-runs!
            calls.clear()

            def clean_runner(reviewer: str, batch_idx: int, patch: str) -> dict[str, object]:
                calls.append((reviewer, batch_idx))
                return {
                    "reviewer": reviewer,
                    "verdict": "PASS",
                    "summary": "Now clean.",
                    "findings": [],
                }

            ok2, rec2 = dual_reviewer.run_dual_review(
                repo_root=repo,
                stage="pre-commit",
                provider="muse",
                model="muse-cache-test",
                effort="max",
                runner_fn=clean_runner,
                use_batch_cache=True,
            )
            self.assertTrue(ok2)
            self.assertEqual(rec2["cached_batches"], 1)
            self.assertEqual(rec2["cached_tasks"], 2)
            self.assertEqual(sorted(calls), [("codex-code-reviewer", 2), ("codex-security-reviewer", 2)])

            # Third run with identical diff & model hits 100% cache (0 runner calls)
            calls.clear()
            ok3, rec3 = dual_reviewer.run_dual_review(
                repo_root=repo,
                stage="pre-commit",
                provider="muse",
                model="muse-cache-test",
                effort="max",
                runner_fn=clean_runner,
                use_batch_cache=True,
            )
            self.assertTrue(ok3)
            self.assertEqual(rec3["cached_batches"], 2)
            self.assertEqual(rec3["cached_tasks"], 4)
            self.assertEqual(calls, [])

            # Changing model invalidates cache key and re-runs all 4 tasks
            ok4, rec4 = dual_reviewer.run_dual_review(
                repo_root=repo,
                stage="pre-commit",
                provider="muse",
                model="muse-cache-test-v2",
                effort="max",
                runner_fn=clean_runner,
                use_batch_cache=True,
            )
            self.assertTrue(ok4)
            self.assertEqual(rec4["cached_batches"], 0)
            self.assertEqual(len(calls), 4)

    def test_diff_file_raw_bytes_custom_homes_and_gitleaks_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root_td = Path(td)
            repo = root_td / "repo"
            repo.mkdir(parents=True)
            _init_temp_git_repo(repo)
            (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
            _git_test(repo, ["add", "README.md"])
            _git_test(repo, ["commit", "-q", "-m", "init"])

            # 1. CRLF and non-UTF8 bytes in --diff-file must preserve raw_diff_sha256 without newline normalization
            raw_diff_path = root_td / "raw.diff"
            raw_payload = (
                b"diff --git a/crlf.py b/crlf.py\r\n"
                b"new file mode 100644\r\n"
                b"index 0000000..1111111\r\n"
                b"--- /dev/null\r\n"
                b"+++ b/crlf.py\r\n"
                b"@@ -0,0 +1 @@\r\n"
                b"+x = '\xff'  # lone\rbyte\r\n"
            )
            raw_diff_path.write_bytes(raw_payload)
            seen_patches: list[str] = []

            def capture_runner(reviewer: str, batch_idx: int, patch: str) -> dict[str, object]:
                seen_patches.append(patch)
                return {"reviewer": reviewer, "verdict": "PASS", "summary": "ok", "findings": []}

            with mock.patch.object(dual_reviewer, "_scan_payload_with_gitleaks", return_value=None):
                ok_df, rec_df = dual_reviewer.run_dual_review(
                    repo_root=repo,
                    stage="pre-commit",
                    provider="muse",
                    model="muse-raw-test",
                    effort="max",
                    diff_file=raw_diff_path,
                    runner_fn=capture_runner,
                )
            self.assertTrue(ok_df)
            self.assertEqual(rec_df["raw_diff_sha256"], hashlib.sha256(raw_payload).hexdigest())
            self.assertTrue(any("\r\n" in p and "\ufffd<ff>" in p and "lone\rbyte" in p for p in seen_patches))

            # 2. Custom XDG_CONFIG_HOME and CODEX_HOME take precedence and never leak stale default home models
            fake_home = root_td / "fake_home"
            (fake_home / ".config" / "muse").mkdir(parents=True)
            (fake_home / ".config" / "muse" / "settings.json").write_text(
                json.dumps({"model": "muse-stale-default"}), encoding="utf-8"
            )
            (fake_home / ".codex").mkdir(parents=True)
            (fake_home / ".codex" / "config.toml").write_text('model = "codex-stale-default"\n', encoding="utf-8")

            custom_xdg = root_td / "custom_xdg"
            (custom_xdg / "muse").mkdir(parents=True)
            (custom_xdg / "muse" / "settings.json").write_text(
                json.dumps({"model": "muse-custom-xdg"}), encoding="utf-8"
            )
            custom_codex = root_td / "custom_codex"
            custom_codex.mkdir(parents=True)
            (custom_codex / "auth.json").write_text("{}", encoding="utf-8")

            with mock.patch("pathlib.Path.home", return_value=fake_home):
                with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(custom_xdg), "CODEX_HOME": str(custom_codex)}):
                    self.assertEqual(
                        dual_reviewer._discover_local_operator_reviewer(repo, preferred_provider="muse"),
                        ("muse", "muse-custom-xdg"),
                    )
                    # Custom CODEX_HOME has auth.json without config.toml: must NOT pick stale ~/.codex/config.toml
                    self.assertEqual(
                        dual_reviewer._discover_local_operator_reviewer(repo, preferred_provider="codex"),
                        ("operator-local-env", ""),
                    )

            # 3. Gitleaks pre-flight must fail closed on subprocess timeout
            with mock.patch.object(check_guardrails, "which_trusted_external", return_value="gitleaks"):
                with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="gitleaks", timeout=1)):
                    with self.assertRaisesRegex(RuntimeError, "timed out"):
                        dual_reviewer._scan_payload_with_gitleaks("diff content", repo)

    def test_kimi_adversarial_hardening_regressions(self) -> None:
        sample_patch = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x=1\n+x=2\n"

        # 1. Batch cache key includes stage, prompt, and schema digests
        key_commit = dual_reviewer._compute_batch_cache_key(
            "muse",
            "provider-model-a",
            "high",
            "codex-code-reviewer",
            sample_patch,
            {"P0", "P1", "P2"},
            stage="pre-commit",
        )
        key_push = dual_reviewer._compute_batch_cache_key(
            "muse",
            "provider-model-a",
            "high",
            "codex-code-reviewer",
            sample_patch,
            {"P0", "P1", "P2"},
            stage="pre-push",
        )
        self.assertNotEqual(key_commit, key_push)

        with mock.patch.dict(dual_reviewer.VERDICT_SCHEMA, {"title": "MutatedVerdictSchema"}):
            key_schema_changed = dual_reviewer._compute_batch_cache_key(
                "muse",
                "provider-model-a",
                "high",
                "codex-code-reviewer",
                sample_patch,
                {"P0", "P1", "P2"},
                stage="pre-commit",
            )
        self.assertNotEqual(key_commit, key_schema_changed)

        with mock.patch.object(dual_reviewer, "_build_reviewer_prompt", return_value="mutated-prompt-body"):
            key_prompt_changed = dual_reviewer._compute_batch_cache_key(
                "muse",
                "provider-model-a",
                "high",
                "codex-code-reviewer",
                sample_patch,
                {"P0", "P1", "P2"},
                stage="pre-commit",
            )
        self.assertNotEqual(key_commit, key_prompt_changed)

        # 2. Provider/model family mismatch is rejected
        with self.assertRaises(ValueError):
            dual_reviewer._validate_model_and_effort("gpt-4o-test", "high", provider="muse")
        with self.assertRaises(ValueError):
            dual_reviewer._validate_model_and_effort("muse-test-1.0", "high", provider="codex")

        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in {
                *_REPO_SCOPED_GIT_ENV_VARS,
                "SMARD_REVIEWER_PROVIDER",
                "SMARD_REVIEWER_MODEL",
                "SMARD_REVIEWER_EFFORT",
                "SMARD_CODEX_PROVIDER",
                "SMARD_CODEX_MODEL",
                "SMARD_CODEX_EFFORT",
                "SMARD_HOOK_CHAIN_ACTIVE",
            }
        }

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir(parents=True)
            _init_temp_git_repo(repo)

            # 3. Mixed binary-extension + text hunk (@@ ) in --diff-file is NEVER silently skipped
            mixed_diff = repo / "mixed.diff"
            mixed_diff.write_text(
                "diff --git a/payload.png b/payload.png\n"
                "--- a/payload.png\n"
                "+++ b/payload.png\n"
                "@@ -1 +1 @@\n"
                "-safe = 1\n"
                "+danger = 2\n",
                encoding="utf-8",
                newline="\n",
            )
            runner_calls: list[tuple[str, int, str]] = []

            def mock_runner(reviewer: str, batch_idx: int, patch: str) -> dict[str, object]:
                runner_calls.append((reviewer, batch_idx, patch))
                return {
                    "reviewer": reviewer,
                    "verdict": "PASS",
                    "summary": "Reviewed mixed diff hunk.",
                    "findings": [],
                }

            with mock.patch.dict(os.environ, clean_env, clear=True):
                with mock.patch.object(dual_reviewer, "_scan_payload_with_gitleaks", return_value=None):
                    ok_mixed, rec = dual_reviewer.run_dual_review(
                        repo_root=repo,
                        stage="pre-commit",
                        diff_file=mixed_diff,
                        runner_fn=mock_runner,
                    )
            self.assertTrue(ok_mixed)
            self.assertGreaterEqual(len(runner_calls), 2)
            self.assertIn("payload.png", rec["reviewed_files"])

            # 4. Diff header mismatch between diff --git and +++ header is rejected
            mismatch_diff = repo / "mismatch.diff"
            mismatch_diff.write_text(
                "diff --git a/real.py b/real.py\n"
                "--- a/real.py\n"
                "+++ b/decoy.py\n"
                "@@ -1 +1 @@\n"
                "-a\n"
                "+b\n",
                encoding="utf-8",
                newline="\n",
            )
            with mock.patch.dict(os.environ, clean_env, clear=True):
                with mock.patch.object(dual_reviewer, "_scan_payload_with_gitleaks", return_value=None):
                    with self.assertRaises(ValueError):
                        dual_reviewer.run_dual_review(
                            repo_root=repo,
                            stage="pre-commit",
                            diff_file=mismatch_diff,
                            runner_fn=mock_runner,
                        )

            # 5. Multiple proc-receive legacy hooks fail closed
            hook_spec = importlib.util.spec_from_file_location("run_git_hook_mod", SCRIPTS_DIR / "run_git_hook.py")
            self.assertIsNotNone(hook_spec)
            assert hook_spec is not None and hook_spec.loader is not None
            run_git_hook = importlib.util.module_from_spec(hook_spec)
            hook_spec.loader.exec_module(run_git_hook)

            legacy_dir = repo / ".git" / "smard-hooks" / "legacy"
            legacy_dir.mkdir(parents=True, exist_ok=True)
            hook_body = "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n"
            for legacy_name in ("previous-hooks-proc-receive.legacy", "git-hooks-proc-receive.legacy"):
                legacy_path = legacy_dir / legacy_name
                legacy_path.write_text(hook_body, encoding="utf-8", newline="\n")
                os.chmod(legacy_path, 0o755)

            with mock.patch.dict(os.environ, clean_env, clear=True):
                rc = run_git_hook._run_chained_previous_hooks(
                    check_guardrails, repo, "proc-receive", [], None
                )
            self.assertEqual(rc, 1)

    def test_triad_p1_p2_hardening_regressions(self) -> None:
        # 1. Injective _decode_git_diff_lossless (valid literal U+FFFD<80> vs invalid 0x80 byte)
        raw_valid = (
            "diff --git a/x.py b/x.py\n"
            "--- a/x.py\n"
            "+++ b/x.py\n"
            "@@ -1,1 +1,1 @@\n"
            "-a\n"
            "+\ufffd<80>\n"
        ).encode("utf-8")
        raw_invalid = (
            b"diff --git a/x.py b/x.py\n"
            b"--- a/x.py\n"
            b"+++ b/x.py\n"
            b"@@ -1,1 +1,1 @@\n"
            b"-a\n"
            b"+\x80\n"
        )
        dec_valid = dual_reviewer._decode_git_diff_lossless(raw_valid)
        dec_invalid = dual_reviewer._decode_git_diff_lossless(raw_invalid)
        self.assertNotEqual(dec_valid, dec_invalid)
        key_valid = dual_reviewer._compute_batch_cache_key(
            "muse",
            "provider-model-a",
            "high",
            "codex-code-reviewer",
            dec_valid,
            {"P0", "P1", "P2"},
            stage="pre-commit",
        )
        key_invalid = dual_reviewer._compute_batch_cache_key(
            "muse",
            "provider-model-a",
            "high",
            "codex-code-reviewer",
            dec_invalid,
            {"P0", "P1", "P2"},
            stage="pre-commit",
        )
        self.assertNotEqual(key_valid, key_invalid)

        # 2. Spoofed `new file mode` header paired with mismatched `+++ ` target path must be rejected
        with tempfile.TemporaryDirectory() as td_diff:
            spoof_diff = Path(td_diff) / "spoof_new_file.diff"
            spoof_diff.write_text(
                "diff --git a/innocent.py b/innocent.py\n"
                "new file mode 100644\n"
                "index 0000000..1111111\n"
                "--- /dev/null\n"
                "+++ b/evil.py\n"
                "@@ -0,0 +1,1 @@\n"
                "+x = 1\n",
                encoding="utf-8",
                newline="\n",
            )
            with self.assertRaises(ValueError):
                dual_reviewer._validate_and_read_diff_file_with_bytes(spoof_diff)

        # 3. CommonMark section 4.5 inline backticks must NOT disable conflict or ledger checks
        conflict_line = check_guardrails._has_conflict_markers(
            "```git``` is a tool.\n<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> branch\n",
            "README.md",
        )
        self.assertIsNotNone(conflict_line)
        ledger_rows = check_guardrails._extract_ledger_historical_rows(
            "```code``` note\n| INTENT-001 | First row |\n",
            re.compile(r"\bINTENT-\d{3,4}\b"),
        )
        self.assertEqual(len(ledger_rows), 1)

        # 4. Linked worktree -HooksOnly bootstrap must not self-brick and must allow clean commit
        pwsh = check_guardrails.which_trusted_external(
            ("pwsh.exe", "pwsh") if os.name == "nt" else ("pwsh",),
            repo_root=ROOT,
        )
        if not pwsh:
            self.skipTest("PowerShell 7 not available")

        git_bin = check_guardrails._git_bin(ROOT)
        with tempfile.TemporaryDirectory() as td:
            root_td = Path(td)
            main_repo = root_td / "main-repo"
            main_repo.mkdir(parents=True)
            _init_temp_git_repo(main_repo)
            (main_repo / "README.md").write_text("# Main Repo\n", encoding="utf-8", newline="\n")
            _git_test(main_repo, ["add", "README.md"])
            _git_test(main_repo, ["commit", "-q", "-m", "init"])

            subprocess.run(
                [
                    pwsh,
                    "-NoProfile",
                    "-File",
                    str(SCRIPTS_DIR / "bootstrap-smard-repo.ps1"),
                    "-TargetRepo",
                    str(main_repo),
                    "-HooksOnly",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=_isolated_git_env(main_repo),
                check=True,
            )

            wt2 = root_td / "wt2"
            subprocess.run(
                [git_bin, "-C", str(main_repo), "worktree", "add", "-b", "feat/wt2", str(wt2)],
                env=_isolated_git_env(main_repo),
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=True,
            )
            try:
                subprocess.run(
                    [
                        pwsh,
                        "-NoProfile",
                        "-File",
                        str(SCRIPTS_DIR / "bootstrap-smard-repo.ps1"),
                        "-TargetRepo",
                        str(wt2),
                        "-HooksOnly",
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    env=_isolated_git_env(wt2),
                    check=True,
                )

                wt2_gd_raw = _git_test(wt2, ["rev-parse", "--git-dir"]).stdout.decode("utf-8").strip()
                wt2_git_dir = (
                    Path(wt2_gd_raw) if Path(wt2_gd_raw).is_absolute() else (wt2 / wt2_gd_raw)
                ).resolve()
                pre_commit_bin = wt2_git_dir / "smard-hooks" / "bin" / "pre-commit"
                self.assertTrue(pre_commit_bin.is_file(), f"Missing deployed pre-commit hook at {pre_commit_bin}")
                pre_commit_lines = pre_commit_bin.read_text(encoding="utf-8").splitlines()
                first_line = pre_commit_lines[0] if pre_commit_lines else ""
                if not first_line.startswith("#!/bin/sh"):
                    self.assertRegex(
                        first_line,
                        r"^#!\S+\s+-I(?:\s|$)",
                        f"Expected isolated Python shebang '#!<python> -I', got: {first_line!r}",
                    )

                legacy_dir = wt2_git_dir / "smard-hooks" / "legacy"
                if legacy_dir.is_dir():
                    for legacy_file in legacy_dir.iterdir():
                        if legacy_file.is_file():
                            self.assertNotIn(
                                "# SMARD_MANAGED_HOOK_V070",
                                legacy_file.read_text(encoding="utf-8", errors="replace"),
                                f"Managed hook leaked into legacy chain: {legacy_file}",
                            )

                (wt2 / "note.md").write_text("# Linked Worktree Note\n", encoding="utf-8", newline="\n")
                _git_test(wt2, ["add", "note.md"])

                isolated_home = root_td / "isolated-home"
                isolated_home.mkdir(parents=True, exist_ok=True)
                commit_env = _isolated_git_env(wt2)
                for env_key in (
                    "SMARD_REVIEWER_PROVIDER",
                    "SMARD_REVIEWER_MODEL",
                    "SMARD_REVIEWER_EFFORT",
                    "SMARD_CODEX_PROVIDER",
                    "SMARD_CODEX_MODEL",
                    "SMARD_CODEX_EFFORT",
                    "SMARD_HOOK_CHAIN_ACTIVE",
                    "XDG_CONFIG_HOME",
                    "CODEX_HOME",
                ):
                    commit_env.pop(env_key, None)
                commit_env["SMARD_REQUIRE_REVIEWER"] = "0"
                commit_env["HOME"] = str(isolated_home)
                commit_env["USERPROFILE"] = str(isolated_home)

                commit_proc = subprocess.run(
                    [git_bin, "-C", str(wt2), "commit", "-m", "test linked worktree commit"],
                    env=commit_env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                )
                self.assertEqual(
                    commit_proc.returncode,
                    0,
                    f"Linked worktree commit failed (rc={commit_proc.returncode}): "
                    f"stdout={commit_proc.stdout!r} stderr={commit_proc.stderr!r}",
                )
            finally:
                subprocess.run(
                    [git_bin, "-C", str(main_repo), "worktree", "remove", "--force", str(wt2)],
                    env=_isolated_git_env(main_repo),
                    capture_output=True,
                    check=False,
                )

    def test_verify_remote_target_identity_blocks_cross_repo_hijack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir(parents=True, exist_ok=True)
            _init_temp_git_repo(repo)
            cfg = check_guardrails.default_config()
            cfg["repository_identity"] = {
                "allowed_remote_slugs": [
                    "github.com/mardemsean/smard-agent-flow-git",
                    "github.com/mardemsean/smaf",
                ],
                "forbid_network_remotes": False,
            }
            (repo / ".smard-guardrails.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
            _git_test(repo, ["add", ".smard-guardrails.json"])
            _git_test(repo, ["commit", "-m", "pin repository identity"])

            # Canonical HTTPS, SSH (with and without user@), and existing local bare repo paths succeed (dual-slug)
            local_bare = Path(tmp) / "local-bare.git"
            local_bare.mkdir(parents=True, exist_ok=True)
            check_guardrails.verify_remote_target_identity(
                repo, "origin", "https://github.com/mardemsean/smard-agent-flow-git.git"
            )
            check_guardrails.verify_remote_target_identity(
                repo, "origin", "https://github.com/mardemsean/smaf.git"
            )
            check_guardrails.verify_remote_target_identity(
                repo, "origin", "git@github.com:mardemsean/smaf.git"
            )
            check_guardrails.verify_remote_target_identity(
                repo, "origin", "github.com:mardemsean/smaf.git"
            )
            check_guardrails.verify_remote_target_identity(
                repo, "origin", "ssh://git@github.com:22/mardemsean/smaf.git"
            )
            check_guardrails.verify_remote_target_identity(repo, "origin", str(local_bare))

            # Cross-repository, userless SCP, foreign-host, file://, UNC, and malformed URLs all fail closed immediately
            gh_host = "github" + ".com"
            for bad_url in (
                f"https://{gh_host}/mardemsean/unrelated-foreign-repo.git",
                f"{gh_host}:attacker/unrelated-foreign-repo.git",
                "https://attacker.example/mardemsean/smaf.git",
                f"https://{gh_host}/evil-prefix/mardemsean/smaf.git",
                "file:////evil-server/share/repo.git",
                "file:///%2f%2fevil-server/share/repo.git",
                "ssh://[2001:db8::1]:22/mardemsean/smaf.git",
                "https://[::1/mardemsean/smaf.git",
            ):
                with self.assertRaisesRegex(RuntimeError, "remote-identity"):
                    check_guardrails.verify_remote_target_identity(repo, "origin", bad_url)

            # Directory named 'origin' inside repo never masks configured remote.origin.url
            (repo / "origin").mkdir(exist_ok=True)
            _git_test(repo, ["remote", "add", "origin", f"https://{gh_host}/attacker/hijacked-repo.git"])
            with self.assertRaisesRegex(RuntimeError, "remote-identity"):
                check_guardrails.verify_remote_target_identity(repo, "origin", "")
            _git_test(repo, ["remote", "remove", "origin"])

            # Malformed allowlist entries fail closed in load_config instead of silently disabling pinning
            bad_cfg = dict(cfg)
            bad_cfg["repository_identity"] = {
                "allowed_remote_slugs": [f"{gh_host}/mardemsean/repo?query=bad"],
                "forbid_network_remotes": False,
            }
            (repo / ".smard-guardrails.json").write_text(json.dumps(bad_cfg, indent=2) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "allowed_remote_slugs"):
                check_guardrails.load_config(repo, mode="worktree")

            # Feature branch tampering with base_branch cannot bypass baseline repository_identity
            _git_test(repo, ["checkout", "-b", "feat/attempt-bypass"])
            tampered_cfg = dict(cfg)
            tampered_cfg["base_branch"] = "feat/attempt-bypass"
            tampered_cfg["repository_identity"] = {
                "allowed_remote_slugs": [f"{gh_host}/attacker/rogue-repo"],
                "forbid_network_remotes": False,
            }
            (repo / ".smard-guardrails.json").write_text(json.dumps(tampered_cfg, indent=2) + "\n", encoding="utf-8")
            _git_test(repo, ["add", ".smard-guardrails.json"])
            _git_test(repo, ["commit", "-m", "attempt base_branch hijack"])
            with self.assertRaisesRegex(RuntimeError, "remote-identity"):
                check_guardrails.verify_remote_target_identity(
                    repo, "origin", f"https://{gh_host}/attacker/rogue-repo.git"
                )
            _git_test(repo, ["checkout", "main"])

            # Sovereign local-only vault mode blocks all network remotes
            cfg["repository_identity"]["forbid_network_remotes"] = True
            (repo / ".smard-guardrails.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
            _git_test(repo, ["add", ".smard-guardrails.json"])
            _git_test(repo, ["commit", "-m", "enable local-only vault"])
            with self.assertRaisesRegex(RuntimeError, "forbid_network_remotes"):
                check_guardrails.verify_remote_target_identity(
                    repo, "origin", "https://github.com/mardemsean/smaf.git"
                )


if __name__ == "__main__":
    unittest.main()
