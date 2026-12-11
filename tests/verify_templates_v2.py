"""Deterministic test suite verifying all 25 SMard-Agent-Flow v0.7.0 templates and interactive conformance tick-form."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TPL_DIR = ROOT / "docs" / "production-workflow" / "templates-v2"

REQUIRED_YAML_KEYS = {
    "doc_id",
    "doc_type",
    "record_id",
    "title",
    "project",
    "state",
    "version",
    "git_repo",
    "git_branch",
    "git_commit_sha",
    "file_sha256",
    "created_at",
    "updated_at",
    "human_authority",
    "agent_collaborator",
    "ratification_receipt",
    "applies_to",
    "upstream_refs",
    "prev_doc",
    "next_doc",
    "refresh_cadence",
    "tags",
}


def _parse_frontmatter(text: str) -> dict[str, str]:
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, flags=re.S)
    if not m:
        return {}
    out: dict[str, str] = {}
    for line in m.group(1).splitlines():
        if ":" in line and not line.lstrip().startswith("-"):
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


class TestTemplatesV2(unittest.TestCase):
    def test_exact_25_markdown_templates_and_html_tick_form_zero_txt(self) -> None:
        self.assertTrue(TPL_DIR.is_dir(), f"Missing templates-v2 dir: {TPL_DIR}")
        md_files = sorted(p for p in TPL_DIR.iterdir() if p.is_file() and p.suffix == ".md")
        txt_files = [p for p in TPL_DIR.rglob("*") if p.is_file() and p.suffix.lower() == ".txt"]
        self.assertEqual(len(txt_files), 0, f"Forbidden .txt files: {txt_files}")
        self.assertEqual(len(md_files), 25, f"Expected 25 .md templates, got {len(md_files)}")

        html_form = TPL_DIR / "assets" / "conformance-checkup-tick-form.html"
        self.assertTrue(html_form.is_file(), f"Missing interactive conformance HTML tick-form: {html_form}")
        html_text = html_form.read_text(encoding="utf-8")
        for required_token in (
            "font-size: 19px",
            "BREACH",
            "UNDERSPECIFIED",
            "PHASE-DEFERRED",
            "CONGENITAL",
            "CARRYOVER",
            "REOPENED",
            "SKIP:DIRECT-FIX-CHEAPER",
            "BUG-TRIAGE-LEDGER.md",
        ):
            self.assertIn(required_token, html_text, f"HTML tick-form missing '{required_token}'")

    def test_yaml_headers_blocks_2_to_5_and_hamiltonian_chain(self) -> None:
        md_files = sorted(p for p in TPL_DIR.iterdir() if p.is_file() and p.suffix == ".md")
        by_name = {p.name: p for p in md_files}
        next_map: dict[str, str] = {}

        for p in md_files:
            text = p.read_text(encoding="utf-8")
            fm = _parse_frontmatter(text)
            missing = REQUIRED_YAML_KEYS - set(fm.keys())
            self.assertEqual(missing, set(), f"{p.name} missing frontmatter keys: {missing}")
            self.assertEqual(fm["version"], "0.7.0", f"{p.name} version != 0.7.0")

            # Count top-level ## blocks after frontmatter
            body = re.sub(r"^---\s*\n.*?\n---\s*\n", "", text, count=1, flags=re.S)
            h2s = re.findall(r"^## \d+\.\s+.+$", body, flags=re.M)
            self.assertGreaterEqual(len(h2s), 2, f"{p.name} has <2 blocks: {h2s}")
            self.assertLessEqual(len(h2s), 5, f"{p.name} has >5 blocks: {h2s}")

            # Verify bidirectional footer
            self.assertIn("<!-- smard-doc-chain:start -->", body, f"{p.name} missing chain footer start")
            self.assertIn("<!-- smard-doc-chain:end -->", body, f"{p.name} missing chain footer end")
            prev_doc = fm["prev_doc"]
            next_doc = fm["next_doc"]
            self.assertIn(prev_doc, by_name, f"{p.name} prev_doc '{prev_doc}' does not exist")
            self.assertIn(next_doc, by_name, f"{p.name} next_doc '{next_doc}' does not exist")
            self.assertIn(f"({prev_doc})", body, f"{p.name} footer missing hyperlink to prev_doc {prev_doc}")
            self.assertIn(f"({next_doc})", body, f"{p.name} footer missing hyperlink to next_doc {next_doc}")
            next_map[p.name] = next_doc

        # Verify complete Hamiltonian cycle of length 25 starting at 01-INTENT.md
        visited: list[str] = []
        cur = "01-INTENT.md"
        for _ in range(25):
            self.assertNotIn(cur, visited, f"Cycle closed early at {cur}: {visited}")
            visited.append(cur)
            cur = next_map[cur]
        self.assertEqual(len(visited), 25)
        self.assertEqual(cur, "01-INTENT.md", f"Chain did not close back to 01-INTENT.md, ended at {cur}")

    def test_at_least_15_diagrams_and_accessibility_limits(self) -> None:
        md_files = sorted(p for p in TPL_DIR.iterdir() if p.is_file() and p.suffix == ".md")
        diagram_files = 0
        for p in md_files:
            text = p.read_text(encoding="utf-8")
            blocks = re.findall(r"```mermaid\s*\n(.*?)```", text, flags=re.S)
            if not blocks:
                continue
            diagram_files += 1
            for blk in blocks:
                if "flowchart" in blk:
                    self.assertIn("fontSize", blk, f"{p.name} flowchart missing 26px init")
                    labels = re.findall(r'[A-Za-z0-9_]+\["([^"]+)"\]', blk)
                    self.assertLessEqual(len(labels), 12, f"{p.name} flowchart exceeds 12 nodes: {len(labels)}")
                    for lbl in labels:
                        self.assertLessEqual(len(lbl), 22, f"{p.name} node label > 22 chars: '{lbl}' ({len(lbl)})")
                        self.assertNotIn("<", lbl, f"{p.name} node label contains HTML tag: '{lbl}'")

        self.assertGreaterEqual(diagram_files, 18, f"Expected >= 18 templates with diagrams, got {diagram_files}")
        self.assertEqual(diagram_files, 19, f"Expected exact 19 templates with diagrams, got {diagram_files}")


if __name__ == "__main__":
    unittest.main()
