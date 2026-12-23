"""Offline smoke tests for sanitized deterministic guardrails and PR #11 visual integrity."""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_guardrails  # noqa: E402
import dual_reviewer  # noqa: E402

# Generic structural vendor model-version & legacy module grammar patterns (zero private codenames or hashes).
_PRIVATE_MODEL_OR_MODULE_GRAMMAR_RE = re.compile(
    r"\b(?:"
    r"gpt-\d+\.\d+-(?!(?:sample|test|mock|dummy)\b)[a-z0-9._-]+"
    r"|muse-(?!(?:argv|auth|bin|cache|cfg|cli|code|custom|dir|dummy|effort|env|exec|family|home|local|mock|model|prefix|provider|raw|rev|sample|settings|slug|stale|test|tmp|ver|version)\b)[a-z]{5,}(?:-(?:full-)?\d+\.\d+[a-z0-9._-]*)?"
    r"|kimi-code/(?!(?:sample|test|mock|dummy|config\.toml)\b)[a-z0-9._-]+"
    r"|codex_(?!(?:sample|test|mock|dummy)\b)[a-z]+_reviewer"
    r")\b",
    re.IGNORECASE,
)


class TestGuardrailsSanitized(unittest.TestCase):
    def test_config_loads_without_hardcoded_private_reviewers(self) -> None:
        cfg_path = ROOT / ".smard-guardrails.json"
        raw = cfg_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        self.assertEqual(data["micro_pr"]["max_reviewable_files"], 20)
        self.assertEqual(data["micro_pr"]["max_changed_lines"], 800)
        self.assertIn("reviewer_gate", data)
        self.assertEqual(data["reviewer_gate"]["provider"], "operator-local-env")
        self.assertEqual(data["reviewer_gate"].get("model", ""), "")
        self.assertIsNone(
            _PRIVATE_MODEL_OR_MODULE_GRAMMAR_RE.search(raw),
            "Concrete vendor reviewer model or legacy reviewer identifier found in .smard-guardrails.json",
        )

    def test_default_config_matches_public_boundary(self) -> None:
        cfg = check_guardrails.default_config()
        self.assertEqual(cfg["reviewer_gate"]["provider"], "operator-local-env")
        self.assertEqual(cfg["reviewer_gate"]["model"], "")
        self.assertEqual(cfg["micro_pr"]["max_reviewable_files"], 20)
        self.assertEqual(dual_reviewer.DEFAULT_PROVIDER, "operator-local-env")
        self.assertEqual(dual_reviewer.DEFAULT_MODEL, "")
        self.assertEqual(dual_reviewer.DEFAULT_MUSE_MODEL, "")
        self.assertEqual(dual_reviewer.DEFAULT_CODEX_MODEL, "")
        self.assertEqual(dual_reviewer.DEFAULT_KIMI_MODEL, "")

    def test_redacts_personal_profile_paths(self) -> None:
        sample = "error at " + "C:\\" + "Users\\example\\secret\\file.py and " + "/home/" + "alice/key"
        redacted = check_guardrails.redact_personal_paths(sample)
        self.assertNotIn("example", redacted)
        self.assertNotIn("alice", redacted)
        self.assertIn("<redacted-personal-path>", redacted)

    def test_templates_and_generator_have_zero_private_reviewer_identifiers(self) -> None:
        targets = [
            ROOT / "scripts" / "build_templates_v2.py",
            ROOT / "scripts" / "dual_reviewer.py",
            ROOT / "tests" / "test_guardrails_and_reviewer.py",
            ROOT / "tests" / "test_guardrails_smoke.py",
            ROOT / "docs" / "production-workflow" / "templates-v2" / "19-DETERMINISTIC-GUARDRAILS.md",
            ROOT / "docs" / "production-workflow" / "templates-v2" / "20-PULL-REQUEST-TEMPLATE.md",
        ]
        for path in targets:
            text = path.read_text(encoding="utf-8")
            hits: list[str] = []
            check_guardrails._scan_text_for_personal_paths(path.name, text, hits)
            self.assertEqual(hits, [], f"Personal/external host path leaked in {path.name}: {hits}")
            match = _PRIVATE_MODEL_OR_MODULE_GRAMMAR_RE.search(text)
            self.assertIsNone(
                match,
                f"Concrete vendor reviewer model or legacy reviewer identifier leaked in {path.name}",
            )

        tmpl_guard = (
            ROOT / "docs" / "production-workflow" / "templates-v2" / "19-DETERMINISTIC-GUARDRAILS.md"
        ).read_text(encoding="utf-8")
        self.assertIn("operator-local-env", tmpl_guard)
        self.assertIn("dual_reviewer.py", tmpl_guard)

    def test_guardrails_visual_is_real_binary_png(self) -> None:
        img = ROOT / "docs" / "assets" / "pr11-deterministic-guardrails-pipeline.png"
        self.assertTrue(img.is_file(), f"Missing visual PNG: {img}")
        self.assertEqual(img.read_bytes()[:8], b"\x89PNG\r\n\x1a\n")

    def test_mandatory_root_news_md_and_template_present_and_protected(self) -> None:
        news_root = ROOT / "NEWS.md"
        news_tpl = ROOT / "templates" / "NEWS.md"
        self.assertTrue(news_root.is_file(), "Root NEWS.md must exist")
        self.assertTrue(news_tpl.is_file(), "Canonical templates/NEWS.md must exist")
        tpl_txt = news_tpl.read_text(encoding="utf-8")
        self.assertIn("# {{PROJECT_SLUG}} 0.1.0", tpl_txt)
        for sec in (
            "## Breaking changes",
            "## API changes",
            "## New features",
            "## Major changes",
            "## Minor changes and fixes",
            "## Bug fixes",
            "## Other user-facing changes",
            "## Documentation",
            "## Performance and code quality improvements",
            "## Dependency related changes",
            "## Infrastructure",
            "## CI",
            "## Testing",
            "## Internals",
            "## Ecosystem integration and adoption",
            "## Other",
        ):
            self.assertIn(sec, tpl_txt, f"Missing section {sec} in templates/NEWS.md")
        cfg = json.loads((ROOT / ".smard-guardrails.json").read_text(encoding="utf-8"))
        self.assertIn("NEWS.md", cfg["protected_paths"])
        bs_txt = (ROOT / "scripts" / "bootstrap-smard-repo.ps1").read_text(encoding="utf-8")
        self.assertIn('Dst = "NEWS.md"', bs_txt)


if __name__ == "__main__":
    unittest.main()
