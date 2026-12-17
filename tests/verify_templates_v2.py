"""Deterministic test suite verifying all 25 SMard-Agent-Flow v0.7.0 templates and interactive conformance tick-form."""

from __future__ import annotations

import os
import re
import stat
import sys
import unittest
from pathlib import Path

RAW_ROOT = Path(__file__).parent.parent
_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

_NODE_DEF_RE = re.compile(
    r"([A-Za-z0-9_]+)\s*(?:\[\[([^\]]+)\]\]|\(\[([^\]]+)\]\)|\[([^\]]+)\]|\{([^}]+)\}|\(([^)]+)\))"
)
_ARROW_OP_RE = r"(?:-->|-\.->|==>|<-->|---|-\.-|===)"
_MERMAID_26PX_INIT_RE = re.compile(r"%%\{init:[^\n]*['\"]fontSize['\"]\s*:\s*['\"]26px['\"][^\n]*\}%%")
_MERMAID_FLOWCHART_DECL_RE = re.compile(r"^\s*(?:flowchart|graph)\b", flags=re.M)
_MERMAID_VALID_DECL_RE = re.compile(
    r"^\s*(?:flowchart|graph|sequenceDiagram|stateDiagram(?:-v2)?|classDiagram|erDiagram|xychart-beta)\b",
    flags=re.M,
)
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*([^\n]*)$")


def _lexists(path: Path) -> bool:
    try:
        os.lstat(path)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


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


def _is_darwin_system_root_alias(cur: Path) -> bool:
    if sys.platform != "darwin":
        return False
    if cur.parent != Path("/") or cur.name not in {"var", "tmp", "etc"}:
        return False
    try:
        target = os.readlink(cur)
    except OSError:
        return False
    return target in {f"private/{cur.name}", f"/private/{cur.name}"}


def _validate_root(raw_root: Path) -> Path:
    abs_root = Path(os.path.abspath(str(raw_root)))
    for anc in (abs_root, *abs_root.parents):
        if anc.parent == anc:
            break
        if _is_darwin_system_root_alias(anc):
            continue
        if _lexists(anc) and _is_reparse_or_symlink(anc):
            raise AssertionError(f"Repository root has symlink or junction ancestor: {anc}")
    return abs_root.resolve(strict=True)


def _assert_no_reparse_chain(root: Path, rel_parts: tuple[str, ...]) -> Path:
    if _is_reparse_or_symlink(root) and not _is_darwin_system_root_alias(root):
        raise AssertionError(f"Repository root must not be a symlink or junction: {root}")
    cur = root
    for seg in rel_parts:
        cur = cur / seg
        if _lexists(cur) and _is_reparse_or_symlink(cur):
            raise AssertionError(f"Symlink or junction ancestor rejected on template path: {cur}")
    return cur


def _read_regular_utf8_nofollow(path: Path) -> str:
    if _is_reparse_or_symlink(path):
        raise AssertionError(f"Symlink or junction rejected: {path}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AssertionError(f"Non-regular template file rejected: {path}")
        chunks: list[bytes] = []
        while True:
            blk = os.read(fd, 65536)
            if not blk:
                break
            chunks.append(blk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if raw.startswith(b"\xef\xbb\xbf"):
        raise AssertionError(f"UTF-8 BOM is forbidden on template artifact: {path}")
    return raw.decode("utf-8", errors="strict")


def _resolve_tpl_dirs(root: Path) -> list[Path]:
    dirs: list[Path] = []
    for rel_parts in (
        ("docs", "production-workflow", "templates-v2"),
        ("plugin", "smard-agent-flow", "method", "docs", "production-workflow", "templates-v2"),
        ("TEMPLATES", "v0.7.0"),
    ):
        cand = _assert_no_reparse_chain(root, rel_parts)
        if cand.is_dir():
            dirs.append(cand)
    return dirs or [_assert_no_reparse_chain(root, ("docs", "production-workflow", "templates-v2"))]


def _strip_fenced_blocks_and_extract_mermaid(body: str) -> tuple[str, list[str]]:
    """Strip all CommonMark fenced blocks (`3+` backticks/tildes) and collect `mermaid` blocks accurately."""
    non_fenced_lines: list[str] = []
    mermaid_blocks: list[str] = []
    cur_mermaid: list[str] = []
    fence_char = ""
    fence_len = 0
    in_mermaid = False

    for raw_ln in body.splitlines():
        if fence_char:
            if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$", raw_ln):
                if in_mermaid:
                    mermaid_blocks.append("\n".join(cur_mermaid))
                    cur_mermaid = []
                    in_mermaid = False
                fence_char = ""
                fence_len = 0
            elif in_mermaid:
                cur_mermaid.append(raw_ln)
            continue

        m_open = _FENCE_OPEN_RE.match(raw_ln)
        if m_open:
            tok = m_open.group(1)
            info = m_open.group(2).strip().split()
            fence_char = tok[0]
            fence_len = len(tok)
            in_mermaid = bool(info and info[0].lower() == "mermaid")
            cur_mermaid = []
            continue

        non_fenced_lines.append(raw_ln)

    return "\n".join(non_fenced_lines), mermaid_blocks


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

_FLOWCHART_KEYWORDS = {
    "flowchart", "graph", "TD", "TB", "BT", "RL", "LR", "subgraph", "end",
    "style", "classDef", "class", "click", "linkStyle", "direction",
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
    def setUp(self) -> None:
        self.root = _validate_root(RAW_ROOT)

    def _assert_clean_template_tree(self, tpl_dir: Path) -> list[Path]:
        self.assertFalse(_is_reparse_or_symlink(tpl_dir), f"Symlinked template directory rejected: {tpl_dir}")
        self.assertTrue(tpl_dir.is_dir(), f"Missing templates-v2 dir: {tpl_dir}")
        assets_dir = tpl_dir / "assets"
        self.assertFalse(_is_reparse_or_symlink(assets_dir), f"Symlinked assets directory rejected: {assets_dir}")
        for entry in tpl_dir.rglob("*"):
            self.assertFalse(_is_reparse_or_symlink(entry), f"Symlink/junction forbidden inside {tpl_dir}: {entry}")
        return sorted(
            p for p in tpl_dir.iterdir()
            if not _is_reparse_or_symlink(p) and p.is_file() and p.suffix == ".md"
        )

    def test_exact_25_markdown_templates_and_html_tick_form_zero_txt(self) -> None:
        expected_prefixes = [f"{i:02d}-" for i in range(1, 26)]
        for tpl_dir in _resolve_tpl_dirs(self.root):
            md_files = self._assert_clean_template_tree(tpl_dir)
            txt_files = [p.name for p in tpl_dir.rglob("*") if p.is_file() and p.suffix.lower() == ".txt"]
            self.assertEqual(len(txt_files), 0, f"Forbidden .txt files in {tpl_dir}: {txt_files}")
            self.assertEqual(len(md_files), 25, f"Expected 25 .md templates in {tpl_dir}, got {len(md_files)}")
            actual_prefixes = [p.name[:3] for p in md_files]
            self.assertEqual(actual_prefixes, expected_prefixes, f"Expected ordered 01-..25- prefixes, got {actual_prefixes}")
            self.assertEqual(md_files[0].name, "01-INTENT.md")
            self.assertEqual(md_files[-1].name, "25-PASSAGE-HANDOFF.md")

            html_form = tpl_dir / "assets" / "conformance-checkup-tick-form.html"
            self.assertFalse(_is_reparse_or_symlink(html_form), f"Symlinked HTML tick-form rejected: {html_form}")
            self.assertTrue(html_form.is_file(), f"Missing interactive conformance HTML tick-form: {html_form}")
            html_text = _read_regular_utf8_nofollow(html_form)
            for required_token in (
                "font-size: 19px",
                ".axis-title { color: var(--muted-strong); font-size: 18px;",
                'c.type = "radio"',
                "storage-error",
                "saved-select",
                "ENCODED_SCOPE",
                "validateMetadata",
                "BREACH",
                "UNDERSPECIFIED",
                "PHASE-DEFERRED",
                "CONGENITAL",
                "CARRYOVER",
                "REOPENED",
                "SKIP:DIRECT-FIX-CHEAPER",
                "BUG-TRIAGE-LEDGER.md",
            ):
                self.assertTrue(required_token in html_text, f"HTML tick-form missing '{required_token}'")

    def test_yaml_headers_blocks_2_to_5_and_hamiltonian_chain(self) -> None:
        for tpl_dir in _resolve_tpl_dirs(self.root):
            md_files = self._assert_clean_template_tree(tpl_dir)
            by_name = {p.name: p for p in md_files}
            next_map: dict[str, str] = {}
            prev_map: dict[str, str] = {}

            for p in md_files:
                text = _read_regular_utf8_nofollow(p)
                fm = _parse_frontmatter(text)
                missing = REQUIRED_YAML_KEYS - set(fm.keys())
                self.assertEqual(missing, set(), f"{p.name} missing frontmatter keys: {missing}")
                self.assertNotIn("file_sha256", fm, f"{p.name} must not contain self-referential file_sha256")
                self.assertEqual(fm["version"], "0.7.0", f"{p.name} version != 0.7.0")

                body = re.sub(r"^---\s*\n.*?\n---\s*\n", "", text, count=1, flags=re.S)
                body_no_fences, _ = _strip_fenced_blocks_and_extract_mermaid(body)
                h2s = re.findall(r"^##\s+.+$", body_no_fences, flags=re.M)
                self.assertGreaterEqual(len(h2s), 2, f"{p.name} has <2 blocks: {len(h2s)}")
                self.assertLessEqual(len(h2s), 5, f"{p.name} has >5 blocks: {len(h2s)}")

                footer_m = re.search(
                    r"<!-- smard-doc-chain:start -->(.*?)<!-- smard-doc-chain:end -->",
                    body_no_fences,
                    flags=re.S,
                )
                self.assertIsNotNone(footer_m, f"{p.name} missing smard-doc-chain footer markers outside code fences")
                footer_txt = footer_m.group(1) if footer_m else ""
                prev_doc = fm["prev_doc"]
                next_doc = fm["next_doc"]
                self.assertNotEqual(prev_doc, next_doc, f"{p.name} prev_doc must not equal next_doc")
                self.assertIn(prev_doc, by_name, f"{p.name} prev_doc '{prev_doc}' does not exist")
                self.assertIn(next_doc, by_name, f"{p.name} next_doc '{next_doc}' does not exist")
                self.assertIsNotNone(
                    re.search(rf"Previous Document \(`prev_doc`\):\*\*\s*\[[^\]]+\]\({re.escape(prev_doc)}\)", footer_txt),
                    f"{p.name} footer missing explicit Previous Document link to {prev_doc}",
                )
                self.assertIsNotNone(
                    re.search(rf"Next Document \(`next_doc`\):\*\*\s*\[[^\]]+\]\({re.escape(next_doc)}\)", footer_txt),
                    f"{p.name} footer missing explicit Next Document link to {next_doc}",
                )
                next_map[p.name] = next_doc
                prev_map[p.name] = prev_doc

            for doc_name, nxt in next_map.items():
                self.assertEqual(
                    prev_map[nxt],
                    doc_name,
                    f"Backward link mismatch: {nxt} prev_doc is {prev_map[nxt]!r}, expected {doc_name!r}",
                )

            visited: list[str] = []
            cur = "01-INTENT.md"
            for _ in range(25):
                self.assertNotIn(cur, visited, f"Cycle closed early at {cur}: {visited}")
                visited.append(cur)
                cur = next_map[cur]
            self.assertEqual(len(visited), 25)
            self.assertEqual(cur, "01-INTENT.md", f"Chain did not close back to 01-INTENT.md, ended at {cur}")

    def test_at_least_15_diagrams_and_accessibility_limits(self) -> None:
        for tpl_dir in _resolve_tpl_dirs(self.root):
            md_files = self._assert_clean_template_tree(tpl_dir)
            diagram_files = 0
            total_diagrams = 0
            for p in md_files:
                text = _read_regular_utf8_nofollow(p)
                body = re.sub(r"^---\s*\n.*?\n---\s*\n", "", text, count=1, flags=re.S)
                _, blocks = _strip_fenced_blocks_and_extract_mermaid(body)
                if not blocks:
                    continue
                self.assertEqual(len(blocks), 1, f"{p.name} expected at most 1 Mermaid diagram, found {len(blocks)}")
                diagram_files += 1
                total_diagrams += len(blocks)
                for blk in blocks:
                    self.assertIsNotNone(
                        _MERMAID_26PX_INIT_RE.search(blk),
                        f"{p.name} Mermaid diagram missing explicit 26px themeVariables init directive",
                    )
                    non_comment_body = "\n".join(
                        ln for ln in blk.splitlines() if ln.strip() and not ln.strip().startswith("%%")
                    )
                    self.assertIsNotNone(
                        _MERMAID_VALID_DECL_RE.match(non_comment_body),
                        f"{p.name} Mermaid diagram missing valid supported diagram declaration",
                    )
                    if _MERMAID_FLOWCHART_DECL_RE.match(non_comment_body):
                        node_ids: set[str] = set()
                        labeled_ids: set[str] = set()
                        labels: list[str] = []
                        for line in blk.splitlines():
                            s = line.strip()
                            if not s or s.startswith("%%"):
                                continue
                            for m in _NODE_DEF_RE.finditer(s):
                                nid = m.group(1)
                                if nid not in _FLOWCHART_KEYWORDS:
                                    node_ids.add(nid)
                                    raw_lbl = next((g for g in m.groups()[1:] if g is not None), "").strip().strip('"')
                                    if raw_lbl:
                                        labeled_ids.add(nid)
                                        labels.append(raw_lbl)
                            s_bare = _NODE_DEF_RE.sub(lambda m: m.group(1), s)
                            s_bare = re.sub(r"--\s+[^-]+\s+-->", "-->", s_bare)
                            s_bare = re.sub(r"\|[^|]*\|", " ", s_bare)
                            parts = re.split(_ARROW_OP_RE, s_bare)
                            if len(parts) >= 2:
                                for idx_part, part in enumerate(parts):
                                    side_tokens = [t.strip() for t in part.split("&")]
                                    candidates = (
                                        [side_tokens[-1], *side_tokens[:-1]]
                                        if idx_part == 0
                                        else [side_tokens[0], *side_tokens[1:]]
                                    )
                                    for cand_grp in candidates:
                                        tokens = re.findall(r"\b([A-Za-z0-9_]+)\b", cand_grp)
                                        if tokens:
                                            nid = tokens[-1] if idx_part == 0 else tokens[0]
                                            if nid not in _FLOWCHART_KEYWORDS:
                                                node_ids.add(nid)
                        self.assertLessEqual(len(node_ids), 12, f"{p.name} flowchart/graph exceeds 12 unique nodes: {node_ids}")
                        for nid in node_ids - labeled_ids:
                            labels.append(nid)
                        for lbl in labels:
                            utf16_len = len(lbl.encode("utf-16-le")) // 2
                            self.assertLessEqual(utf16_len, 22, f"{p.name} node label > 22 UTF-16 units: '{lbl}' ({utf16_len})")
                            self.assertFalse("<" in lbl, f"{p.name} node label contains HTML tag: '{lbl}'")

            self.assertEqual(diagram_files, 19, f"Expected exact 19 templates with diagrams, got {diagram_files}")
            self.assertEqual(total_diagrams, 19, f"Expected exact 19 Mermaid diagram blocks, got {total_diagrams}")


if __name__ == "__main__":
    unittest.main()
