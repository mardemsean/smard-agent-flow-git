"""Offline smoke tests for sanitized deterministic guardrails and PR #11 visual integrity."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_guardrails  # noqa: E402


class TestGuardrailsSanitized(unittest.TestCase):
    def test_config_loads_without_hardcoded_private_reviewers(self) -> None:
        cfg_path = ROOT / ".smard-guardrails.json"
        raw = cfg_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        self.assertEqual(data["micro_pr"]["max_reviewable_files"], 20)
        self.assertEqual(data["micro_pr"]["max_changed_lines"], 800)
        self.assertIn("reviewer_gate", data)
        self.assertEqual(data["reviewer_gate"]["provider"], "operator-local-env")
        for forbidden in ("muse-" + "wonder", "gpt-6.3-" + "astra", "codex_dual_" + "reviewer"):
            self.assertNotIn(forbidden, raw.lower())

    def test_default_config_matches_public_boundary(self) -> None:
        cfg = check_guardrails.default_config()
        self.assertEqual(cfg["reviewer_gate"]["provider"], "operator-local-env")
        self.assertEqual(cfg["micro_pr"]["max_reviewable_files"], 20)

    def test_redacts_personal_profile_paths(self) -> None:
        sample = "error at " + "C:\\" + "Users\\example\\secret\\file.py and " + "/home/" + "alice/key"
        redacted = check_guardrails.redact_personal_paths(sample)
        self.assertNotIn("example", redacted)
        self.assertNotIn("alice", redacted)
        self.assertIn("<redacted-personal-path>", redacted)

    def test_templates_and_generator_have_zero_private_reviewer_identifiers(self) -> None:
        targets = [
            ROOT / "scripts" / "build_templates_v2.py",
            ROOT / "docs" / "production-workflow" / "templates-v2" / "19-DETERMINISTIC-GUARDRAILS.md",
            ROOT / "docs" / "production-workflow" / "templates-v2" / "20-PULL-REQUEST-TEMPLATE.md",
        ]
        for path in targets:
            text = path.read_text(encoding="utf-8").lower()
            for forbidden in ("muse-" + "wonder", "gpt-6.3-" + "astra", "codex_dual_" + "reviewer"):
                self.assertNotIn(forbidden, text, f"Private identifier leaked in {path.name}")

    def test_guardrails_visual_is_real_binary_png(self) -> None:
        img = ROOT / "docs" / "assets" / "pr11-deterministic-guardrails-pipeline.png"
        self.assertTrue(img.is_file(), f"Missing visual PNG: {img}")
        self.assertEqual(img.read_bytes()[:8], b"\x89PNG\r\n\x1a\n")


if __name__ == "__main__":
    unittest.main()
