#!/usr/bin/env python3
"""
Deterministic stdlib SQLite FTS5 indexer for SMard-Agent-Flow Spec Governor (`spec_governor/indexer.py`).

Security & determinism guarantees:
  - Checks repository containment and rejects empty strings, Windows UNC/device paths, mixed-separator UNC paths,
    embedded drive/ADS colons, and trailing-dot/space segments purely lexically BEFORE making any filesystem probe
    on `--repo-root`, `--catalog`, or `--db`, then walks every in-root path component rejecting symlinks, Windows
    reparse points, and `'..'` after missing or non-directory components (with Darwin-only `/var`, `/tmp`, `/etc`
    -> `private/*` handling).
  - Reads ADR Markdown and catalog JSON via `O_NOFOLLOW` regular-file descriptors, strips CommonMark code fences
    (`0..3` leading spaces, `3+` backticks/tildes) and inline/multi-line HTML comments before parsing ADR status,
    scope, and `## Decision` headings, validates scope patterns at index time, enforces cross-platform
    case-insensitive `adrZERO.md` and `docs/decisions/ADR-*.md` discovery (failing closed on case collisions),
    and rejects duplicate JSON keys, duplicate ADR/engine IDs, and non-finite JSON numbers.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

_RAW_REPO_ROOT = Path(__file__).parent.parent
_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_ALLOWED_DB_SUFFIXES = {".db", ".sqlite", ".sqlite3"}
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_WIN_RESERVED_DOS_NAMES = frozenset(
    {
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def _write_utf8_json_stdout(payload: Any) -> None:
    text = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(text.encode("utf-8"))
        buf.flush()
    else:
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=True, allow_nan=False) + "\n")
        sys.stdout.flush()


def _is_win_unc_or_device_str(raw: str) -> bool:
    if os.name != "nt" or not raw:
        return False
    norm = raw.replace("/", "\\")
    if norm.startswith("\\\\?\\") or norm.startswith("\\\\.\\"):
        if len(norm) >= 7 and norm[4].isalpha() and norm[5] == ":" and norm[6] == "\\":
            return False
        return True
    return norm.startswith("\\\\")


def _validate_raw_path_input(val: Path | str, label: str) -> Path:
    raw_str = val if isinstance(val, str) else str(val)
    if not raw_str or not raw_str.strip():
        raise ValueError(f"{label} must not be empty or whitespace.")
    if "\x00" in raw_str or "\r" in raw_str or "\n" in raw_str:
        raise ValueError(f"{label} contains forbidden control/newline characters.")
    if os.name == "nt":
        if _is_win_unc_or_device_str(raw_str):
            raise ValueError(f"{label} rejects Windows UNC or device path: {raw_str!r}")
        norm = raw_str.replace("/", "\\")
        if norm.startswith("\\\\?\\") and len(norm) >= 7 and norm[4].isalpha() and norm[5] == ":" and norm[6] == "\\":
            body = norm[4:]
            if len(body) <= 240:
                norm = body
            else:
                raise ValueError(f"{label} exceeds local path length budget: {raw_str!r}")
        # Check drive prefix vs embedded colons (drive-relative `C:foo`, embedded `sub\D:\bar`, or NTFS `:stream`)
        tail = norm
        if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
            if len(norm) < 3 or norm[2] != "\\":
                raise ValueError(f"{label} rejects drive-relative Windows path without root separator: {raw_str!r}")
            tail = norm[3:]
        if ":" in tail:
            raise ValueError(f"{label} rejects embedded ':' drive or alternate data stream token: {raw_str!r}")
        for seg in tail.split("\\"):
            if not seg or seg in {".", ".."}:
                continue
            if seg.endswith((" ", ".")):
                raise ValueError(f"{label} rejects trailing dot/space Windows segment {seg!r}: {raw_str!r}")
            stem = seg.split(".", 1)[0].upper()
            if stem in _WIN_RESERVED_DOS_NAMES:
                raise ValueError(f"{label} rejects reserved Windows device segment {seg!r}: {raw_str!r}")
        return Path(norm)
    return Path(raw_str)


def _safe_local_cwd() -> Path:
    cwd_str = os.getcwd()
    if os.name == "nt" and _is_win_unc_or_device_str(cwd_str):
        raise ValueError("Current working directory must not be a Windows UNC or device path.")
    return _validate_raw_path_input(cwd_str, "cwd")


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


def _is_real_dir_nofollow(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if _is_reparse_or_symlink(path):
        return False
    return stat.S_ISDIR(st.st_mode)


def _is_regular_file_nofollow(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if _is_reparse_or_symlink(path):
        return False
    return stat.S_ISREG(st.st_mode)


def _read_regular_file_nofollow(path: Path, max_bytes: int = 16 * 1024 * 1024) -> bytes:
    if not _is_regular_file_nofollow(path):
        raise ValueError(f"Expected regular non-symlink file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Opened descriptor is not a regular file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"File exceeds {max_bytes}-byte safety ceiling: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            blk = os.read(fd, 65536)
            if not blk:
                break
            total += len(blk)
            if total > max_bytes:
                raise ValueError(f"File grew past {max_bytes}-byte safety ceiling: {path}")
            chunks.append(blk)
        return b"".join(chunks)
    finally:
        os.close(fd)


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


def _strip_markdown_fences_and_comments(text: str) -> str:
    """Remove CommonMark fenced code blocks and inline/multi-line HTML comments outside fences."""
    uncommented_lines: list[str] = []
    fence_char = ""
    fence_len = 0
    in_comment = False

    for raw_ln in text.splitlines():
        if fence_char:
            if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$", raw_ln):
                fence_char = ""
                fence_len = 0
            continue

        if not in_comment:
            m_open = _FENCE_OPEN_RE.match(raw_ln)
            if m_open:
                tok = m_open.group(1)
                fence_char = tok[0]
                fence_len = len(tok)
                continue

        buf: list[str] = []
        pos = 0
        n = len(raw_ln)
        saw_comment_on_line = in_comment
        while pos < n:
            if in_comment:
                end_idx = raw_ln.find("-->", pos)
                if end_idx == -1:
                    pos = n
                else:
                    in_comment = False
                    pos = end_idx + 3
            else:
                start_idx = raw_ln.find("<!--", pos)
                if start_idx == -1:
                    buf.append(raw_ln[pos:])
                    pos = n
                else:
                    saw_comment_on_line = True
                    buf.append(raw_ln[pos:start_idx])
                    in_comment = True
                    pos = start_idx + 4

        reconstructed = "".join(buf)
        if saw_comment_on_line and not reconstructed.strip():
            continue
        uncommented_lines.append(reconstructed)
    return "\n".join(uncommented_lines)


def _validate_scope_glob(pattern: str, source_rel: str) -> str:
    if "\r" in pattern or "\n" in pattern or "\x00" in pattern:
        raise ValueError(f"Scope glob in {source_rel} contains control/newline characters: {pattern!r}")
    cleaned = pattern.strip()
    if not cleaned:
        raise ValueError(f"Empty scope glob in {source_rel}")
    norm = cleaned.replace("\\", "/")
    if norm.startswith("/"):
        raise ValueError(f"Scope glob in {source_rel} must be repository-relative, got {pattern!r}")
    stack: list[str] = []
    for seg in norm.split("/"):
        if ":" in seg:
            raise ValueError(f"Scope glob in {source_rel} must not contain ':' in segment {seg!r}: {pattern!r}")
        if seg in {"", "."}:
            continue
        if seg == "..":
            if not stack:
                raise ValueError(f"Scope glob in {source_rel} escapes repository root via '..': {pattern!r}")
            stack.pop()
        else:
            stack.append(seg)
    return "/".join(stack) if stack else "**"


def _walk_lexical_components_for_symlinks(raw_path: Path) -> Path:
    validated = _validate_raw_path_input(raw_path, "path")
    if validated.is_absolute():
        base = validated
    elif os.name == "nt" and validated.root:
        cwd = _safe_local_cwd()
        base = Path(cwd.drive + "\\").joinpath(*validated.parts[1:])
    else:
        base = _safe_local_cwd() / validated
    parts = base.parts
    if not parts:
        return base
    cur = Path(parts[0])
    for seg in parts[1:]:
        if seg == ".":
            continue
        if seg == "..":
            if not _is_real_dir_nofollow(cur):
                raise ValueError(f"Cannot traverse '..' across missing, non-directory, or symlink component: {cur}")
            cur = cur.parent
            continue
        cand_next = cur / seg
        if _is_darwin_system_root_alias(cand_next):
            cur = Path("/private") / cand_next.name
            continue
        if _lexists(cur) and not _is_real_dir_nofollow(cur):
            raise ValueError(f"Parent component is not a real non-symlink directory: {cur}")
        cur = cand_next
        if _lexists(cur) and _is_reparse_or_symlink(cur):
            raise ValueError(f"Symlink or junction component rejected: {cur}")
    return cur


def _validate_repo_root(repo_root: Path | str) -> Path:
    checked = _validate_raw_path_input(repo_root, "repo_root")
    norm_lex = _walk_lexical_components_for_symlinks(checked)
    abs_root = Path(os.path.abspath(str(norm_lex)))
    if (
        (_lexists(checked) and _is_reparse_or_symlink(checked) and not _is_darwin_system_root_alias(checked))
        or (_lexists(abs_root) and _is_reparse_or_symlink(abs_root) and not _is_darwin_system_root_alias(abs_root))
    ):
        raise ValueError(f"Repository root must not be a symlink/junction: {repo_root}")
    for anc in (abs_root, *abs_root.parents):
        if anc.parent == anc:
            break
        if _is_darwin_system_root_alias(anc):
            continue
        if _lexists(anc) and _is_reparse_or_symlink(anc):
            raise ValueError(f"Repository root has symlink/junction ancestor: {anc}")
    resolved = abs_root.resolve(strict=True)
    if not _is_real_dir_nofollow(resolved):
        raise ValueError(f"Repository root is not a directory: {resolved}")
    return resolved


def _ensure_contained_path(candidate: Path | str, root_res: Path, must_exist_file: bool = False) -> Path:
    cand_checked = _validate_raw_path_input(candidate, "candidate_path")
    if cand_checked.is_absolute():
        cand_base = cand_checked
    elif os.name == "nt" and cand_checked.root:
        cwd = _safe_local_cwd()
        cand_base = Path(cwd.drive + "\\").joinpath(*cand_checked.parts[1:])
    else:
        cand_base = _safe_local_cwd() / cand_checked
    cand_str = str(cand_base)
    if os.name == "nt":
        if _is_win_unc_or_device_str(cand_str):
            raise ValueError(f"UNC/device path rejected outside local repository root ({root_res}): {candidate}")
        raw_abs = Path(os.path.abspath(cand_str))
        root_abs = Path(os.path.abspath(str(root_res)))
        if raw_abs.anchor.lower() != root_abs.anchor.lower():
            raise ValueError(f"Path anchor escapes repository root ({root_res}): {candidate}")
    else:
        raw_abs = Path(os.path.abspath(cand_str))
        if len(raw_abs.parts) >= 2 and _is_darwin_system_root_alias(Path(raw_abs.parts[0]) / raw_abs.parts[1]):
            raw_abs = Path("/private", raw_abs.parts[1], *raw_abs.parts[2:])
        root_abs = Path(os.path.abspath(str(root_res)))
        if len(root_abs.parts) >= 2 and _is_darwin_system_root_alias(Path(root_abs.parts[0]) / root_abs.parts[1]):
            root_abs = Path("/private", root_abs.parts[1], *root_abs.parts[2:])
        if not (raw_abs == root_abs or raw_abs.is_relative_to(root_abs)):
            raise ValueError(f"Path escapes repository root ({root_res}): {candidate}")

    norm_cand = _walk_lexical_components_for_symlinks(cand_base)
    expanded_abs = Path(os.path.abspath(str(norm_cand))).resolve(strict=False)
    if not (expanded_abs == root_res or expanded_abs.is_relative_to(root_res)):
        raise ValueError(f"Path escapes repository root ({root_res}): {candidate}")

    rel_parts = expanded_abs.relative_to(root_res).parts if expanded_abs != root_res else ()
    cur_walk = root_res
    last_idx = len(rel_parts) - 1
    for idx, part in enumerate(rel_parts):
        cur_walk = cur_walk / part
        if _lexists(cur_walk):
            if _is_reparse_or_symlink(cur_walk):
                raise ValueError(f"Symlink or junction inside repository rejected: {cur_walk}")
            if idx < last_idx and not _is_real_dir_nofollow(cur_walk):
                raise ValueError(f"Intermediate path component is not a directory: {cur_walk}")

    resolved = cur_walk.resolve(strict=must_exist_file)
    if not (resolved == root_res or resolved.is_relative_to(root_res)):
        raise ValueError(f"Resolved path escapes repository root ({root_res}): {candidate}")
    if must_exist_file and not _is_regular_file_nofollow(resolved):
        raise ValueError(f"Expected regular file inside repository: {candidate}")
    return resolved


def _ensure_contained_regular_file(path: Path | str, root_res: Path) -> Path:
    return _ensure_contained_path(path, root_res, must_exist_file=True)


def _mkdir_contained_parents_nofollow(target_file: Path, root_res: Path) -> None:
    rel_parts = target_file.parent.relative_to(root_res).parts if target_file.parent != root_res else ()
    cur = root_res
    for part in rel_parts:
        cur = cur / part
        if _lexists(cur):
            if not _is_real_dir_nofollow(cur):
                raise ValueError(f"Database parent component is not a real non-symlink directory: {cur}")
        else:
            cur.mkdir(exist_ok=True)
            if not _is_real_dir_nofollow(cur):
                raise ValueError(f"Created database parent failed directory/no-symlink verification: {cur}")


def _find_unique_case_insensitive_child_dir(parent: Path, target_lower: str) -> Path | None:
    matches = sorted(
        (p for p in parent.iterdir() if p.name.lower() == target_lower),
        key=lambda x: x.name,
    )
    if not matches:
        return None
    if len(matches) > 1:
        raise ValueError(f"Case-colliding {target_lower!r} directories in {parent}: {[p.name for p in matches]}")
    chosen = matches[0]
    if _is_reparse_or_symlink(chosen):
        raise ValueError(f"Symlinked {target_lower} directory rejected: {chosen}")
    return chosen if _is_real_dir_nofollow(chosen) else None


def _strict_bool_flag(val: Any, field_name: str, eng_id: str) -> int:
    if isinstance(val, bool):
        return int(val)
    if type(val) is int and val in {0, 1}:
        return val
    raise ValueError(f"Catalog engine {eng_id!r} field {field_name!r} must be a boolean, got {val!r}")


def _strict_nonneg_int(val: Any, field_name: str, eng_id: str) -> int:
    if type(val) is int and val >= 0:
        return val
    raise ValueError(f"Catalog engine {eng_id!r} field {field_name!r} must be a non-negative integer, got {val!r}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key {k!r} is forbidden")
        out[k] = v
    return out


def _strict_json_loads(raw_text: str, source_label: str) -> Any:
    try:
        obj = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"Non-standard JSON constant {c!r}")),
        )
        json.dumps(obj, allow_nan=False)
        return obj
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError(f"Invalid strict JSON in {source_label}: {exc}") from exc


def _is_quarantined_draft_rel(rel_path: str) -> bool:
    """Return True for paths under specs/drafts/ that must never index as active contracts."""
    return rel_path.replace("\\", "/").lower().startswith("specs/drafts/")


def _extract_applies_when(frontmatter: str, clean_body: str) -> list[str]:
    """Extract Applies when conditions from YAML frontmatter or a ## Applies when section."""
    items: list[str] = []
    if frontmatter:
        m = re.search(r"(?m)^applies_when:[ \t]*(.+?)[ \t]*$", frontmatter)
        if m:
            raw = m.group(1).strip()
            if raw.startswith("["):
                parsed = _strict_json_loads(raw, "frontmatter applies_when")
                if isinstance(parsed, list):
                    items.extend(str(x).strip() for x in parsed if str(x).strip())
            elif raw:
                items.append(raw.strip("\"'"))
    sec = re.search(r"(?ims)^#{2,3}[ \t]+`?Applies when`?[^\n]*\n(.*?)(?=^#{2,3}[ \t]+|\Z)", clean_body)
    if sec:
        for hit in re.findall(r"^[ \t]*-[ \t]*`?([^`\n]+)`?", sec.group(1), flags=re.M):
            if hit.strip() and hit.strip() not in items:
                items.append(hit.strip())
    return items


def _collect_promoted_artifacts_and_aliases(
    root_res: Path,
    adrs: list[dict[str, Any]],
) -> tuple[list[tuple[str, str, str, str, str]], list[tuple[str, str]]]:
    """Collect active ARTIFACTS (excluding specs/drafts/) and stable UID ALIASES."""
    artifacts: list[tuple[str, str, str, str, str]] = [
        (a["id"], "adr", a["path"], a["status"], json.dumps(a.get("applies_when", []), allow_nan=False))
        for a in adrs
        if not _is_quarantined_draft_rel(a["path"])
    ]
    aliases: list[tuple[str, str]] = []
    specs_dir = _find_unique_case_insensitive_child_dir(root_res, "specs")
    if specs_dir is not None:
        for cur, dirs, files in os.walk(specs_dir):
            dirs[:] = [d for d in dirs if d.lower() != "drafts"]
            for fname in sorted(files):
                if fname.lower().endswith(".receipt.json"):
                    continue
                fp = Path(cur) / fname
                rel = fp.relative_to(root_res).as_posix()
                if _is_quarantined_draft_rel(rel) or Path(fname.lower()).stem.endswith("-draft") or _is_reparse_or_symlink(fp):
                    continue
                artifacts.append((f"spec:{rel}", "spec", rel, "promoted", "[]"))
    uid_file = root_res / ".smaf" / "stable-uids.json"
    if _is_regular_file_nofollow(uid_file):
        raw = _read_regular_file_nofollow(uid_file)
        if not raw.startswith(b"\xef\xbb\xbf"):
            data = _strict_json_loads(raw.decode("utf-8", errors="strict"), str(uid_file))
            raw_aliases = data.get("aliases", {}) if isinstance(data, dict) else {}
            if isinstance(raw_aliases, dict):
                aliases.extend((str(k), str(v)) for k, v in sorted(raw_aliases.items()))
    return artifacts, aliases


def _parse_adr_markdown(path: Path, root_res: Path) -> dict[str, Any]:
    safe_path = _ensure_contained_regular_file(path, root_res)
    rel = safe_path.relative_to(root_res).as_posix()
    raw_text = (
        _read_regular_file_nofollow(safe_path)
        .decode("utf-8-sig", errors="strict")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
    )

    frontmatter = ""
    body_text = raw_text
    fm_match = re.match(r"^---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", raw_text, flags=re.S)
    if fm_match:
        frontmatter = fm_match.group(1)
        body_text = raw_text[fm_match.end() :]

    clean_body = _strip_markdown_fences_and_comments(body_text)
    search_surface = (frontmatter + "\n" + clean_body) if frontmatter else clean_body

    title_match = re.search(r"^#[ \t]+(.+)$", clean_body, flags=re.M)
    title = title_match.group(1).strip() if title_match else safe_path.stem

    status_match = re.search(
        r"(?im)^(?:\*\*Status:\*\*|Status:|state:)[ \t]*[\"']?([A-Za-z_-]+)[ \t]*[\"']?[ \t]*$",
        search_surface,
    )
    status = status_match.group(1).strip() if status_match else "Proposed"

    scopes: list[str] = []
    if frontmatter:
        if re.search(r"(?m)^applies_to:[ \t]*$", frontmatter):
            raise ValueError(f"Empty applies_to declaration in {rel} frontmatter")
        fm_applies = re.search(r"(?m)^applies_to:[ \t]*(.+?)[ \t]*$", frontmatter)
        if fm_applies:
            raw_fm = fm_applies.group(1).strip()
            parsed = _strict_json_loads(raw_fm, f"{rel} frontmatter applies_to")
            if not isinstance(parsed, list) or len(parsed) == 0 or not all(isinstance(x, str) and x.strip() for x in parsed):
                raise ValueError(f"applies_to in {rel} must be a non-empty string list, got {parsed!r}")
            for x in parsed:
                norm_g = _validate_scope_glob(x, rel)
                if norm_g not in scopes:
                    scopes.append(norm_g)

    sec_applies = re.search(
        r"(?ims)^#{2,3}[ \t]+`?Applies To`?[^\n]*\n(.*?)(?=^#{2,3}[ \t]+|\Z)",
        clean_body,
    )
    if sec_applies:
        for item in re.findall(r"^[ \t]*-[ \t]*`?([^`\n]+)`?", sec_applies.group(1), flags=re.M):
            cleaned = item.strip()
            if cleaned:
                norm_g = _validate_scope_glob(cleaned, rel)
                if norm_g not in scopes:
                    scopes.append(norm_g)
    if not scopes:
        scopes = ["**"]

    dec_sec = re.search(
        r"(?ims)^##[ \t]+(?:\d+\.[ \t]+)?Decision\b(?![ \t]+(?:Drivers|Context|Criteria)\b)[^\n]*\n(.*?)(?=^##[ \t]+|\Z)",
        clean_body,
    )
    decision = dec_sec.group(1).strip()[:1000] if dec_sec else title
    adr_id_match = re.search(r"(ADR-\d{3,4})", safe_path.name, flags=re.I)
    if adr_id_match:
        adr_id = adr_id_match.group(1).upper()
    else:
        hdr_id_match = re.search(r"\b(ADR-\d{3,4})\b", title, flags=re.I)
        adr_id = hdr_id_match.group(1).upper() if hdr_id_match else safe_path.stem
    return {
        "id": adr_id,
        "title": title,
        "status": status,
        "scopes": scopes,
        "applies_when": _extract_applies_when(frontmatter, clean_body),
        "decision": decision,
        "path": rel,
    }


def build_index(
    repo_root: Path | str | None = None,
    catalog_path: Path | str | None = None,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    root_res = _validate_repo_root(repo_root if repo_root is not None else _RAW_REPO_ROOT)
    explicit_catalog = catalog_path is not None
    cat_arg = _validate_raw_path_input(catalog_path, "catalog_path") if explicit_catalog else (root_res / "spec_governor" / "catalog.json")
    db_arg = _validate_raw_path_input(db_path, "db_path") if db_path is not None else (root_res / "spec_governor" / "index.db")

    adrs: list[dict[str, Any]] = []
    seen_adr_ids: dict[str, str] = {}
    source_files_resolved: set[Path] = set()

    def _register_adr(entry: dict[str, Any], resolved_file: Path) -> None:
        aid_key = str(entry["id"]).upper()
        if aid_key in seen_adr_ids:
            raise ValueError(f"Duplicate ADR identifier {entry['id']!r} in {seen_adr_ids[aid_key]!r} and {entry['path']!r}")
        seen_adr_ids[aid_key] = entry["path"]
        source_files_resolved.add(resolved_file)
        adrs.append(entry)

    docs_dir = _find_unique_case_insensitive_child_dir(root_res, "docs")
    if docs_dir is not None:
        decisions_dir = _find_unique_case_insensitive_child_dir(docs_dir, "decisions")
        if decisions_dir is not None:
            cand_files = sorted(
                (p for p in decisions_dir.iterdir() if p.name.lower().startswith("adr-") and p.name.lower().endswith(".md")),
                key=lambda x: (x.name.lower(), x.name),
            )
            for p in cand_files:
                if p.name.upper() in {"ADR-TEMPLATE.MD", "ADR-000-TEMPLATE.MD"}:
                    continue
                if _is_reparse_or_symlink(p):
                    raise ValueError(f"Symlinked ADR file rejected: {p}")
                if not _is_regular_file_nofollow(p):
                    continue
                _register_adr(_parse_adr_markdown(p, root_res), p.resolve(strict=True))

    root_adr_zero_matches = sorted(
        (p for p in root_res.iterdir() if p.name.lower() == "adrzero.md"),
        key=lambda x: x.name,
    )
    if len(root_adr_zero_matches) > 1:
        raise ValueError(f"Case-colliding root adrZERO.md files detected: {[p.name for p in root_adr_zero_matches]}")
    for adr_zero in root_adr_zero_matches:
        if _is_reparse_or_symlink(adr_zero):
            raise ValueError(f"Symlinked adrZERO.md rejected: {adr_zero}")
        if _is_regular_file_nofollow(adr_zero):
            _register_adr(_parse_adr_markdown(adr_zero, root_res), adr_zero.resolve(strict=True))

    engines: list[dict[str, Any]] = []
    seen_engine_ids: set[str] = set()
    if explicit_catalog:
        safe_cat = _ensure_contained_regular_file(cat_arg, root_res)
    else:
        sg_dir = _find_unique_case_insensitive_child_dir(root_res, "spec_governor")
        if sg_dir is not None:
            cat_matches = sorted(
                (p for p in sg_dir.iterdir() if p.name.lower() == "catalog.json"),
                key=lambda x: x.name,
            )
            if len(cat_matches) > 1:
                raise ValueError(f"Case-colliding catalog.json files in {sg_dir}: {[p.name for p in cat_matches]}")
            safe_cat = _ensure_contained_regular_file(cat_matches[0], root_res) if cat_matches else None
        else:
            safe_cat = None

    if safe_cat is not None:
        cat_files: list[Path] = [safe_cat]
        if not explicit_catalog:
            local_matches = sorted(
                (p for p in safe_cat.parent.iterdir() if p.name.lower() == "catalog.local.json"),
                key=lambda x: x.name,
            )
            if len(local_matches) > 1:
                raise ValueError(f"Case-colliding catalog.local.json files in {safe_cat.parent}: {[p.name for p in local_matches]}")
            if local_matches:
                cat_files.append(_ensure_contained_regular_file(local_matches[0], root_res))
        for cat_file in cat_files:
            source_files_resolved.add(cat_file)
            raw_cat_bytes = _read_regular_file_nofollow(cat_file)
            if raw_cat_bytes.startswith(b"\xef\xbb\xbf"):
                raise ValueError(f"UTF-8 BOM is forbidden on catalog JSON: {cat_file}")
            payload = _strict_json_loads(raw_cat_bytes.decode("utf-8", errors="strict"), str(cat_file))
            if not isinstance(payload, dict) or not isinstance(payload.get("engines"), list):
                raise ValueError(f"Catalog {cat_file} must be a JSON object containing an 'engines' list.")
            for eng in payload["engines"]:
                if not isinstance(eng, dict) or not isinstance(eng.get("id"), str) or not eng["id"].strip():
                    raise ValueError(f"Catalog {cat_file} contains malformed engine entry: {eng!r}")
                eid = eng["id"].strip()
                eid_key = eid.lower()
                if eid_key in seen_engine_ids:
                    raise ValueError(f"Duplicate engine identifier {eid!r} in catalog {cat_file}")
                seen_engine_ids.add(eid_key)
                engines.append(eng)

    safe_db = _ensure_contained_path(db_arg, root_res, must_exist_file=False)
    if safe_db.suffix.lower() not in _ALLOWED_DB_SUFFIXES or safe_db in source_files_resolved:
        raise ValueError(
            f"Database path must use a SQLite extension ({sorted(_ALLOWED_DB_SUFFIXES)}) and never overwrite source files: {safe_db}"
        )
    _mkdir_contained_parents_nofollow(safe_db, root_res)
    safe_db = _ensure_contained_path(db_arg, root_res, must_exist_file=False)
    if _lexists(safe_db) and not _is_regular_file_nofollow(safe_db):
        raise ValueError(f"Database path exists and is not a regular non-symlink file: {safe_db}")

    fd, tmp_str = tempfile.mkstemp(prefix=".index-", suffix=".db.tmp", dir=str(safe_db.parent))
    init_stat = os.fstat(fd)
    os.close(fd)
    tmp_db = Path(tmp_str)

    try:
        if not _is_regular_file_nofollow(tmp_db):
            raise ValueError(f"Temporary database path replaced by non-regular entry: {tmp_db}")
        con = sqlite3.connect(str(tmp_db))
        try:
            with con:
                con.executescript(
                    """
                    CREATE TABLE ADRS (
                        id TEXT PRIMARY KEY,
                        title TEXT NOT NULL,
                        status TEXT NOT NULL,
                        scopes TEXT NOT NULL,
                        applies_when TEXT NOT NULL DEFAULT '[]',
                        decision TEXT NOT NULL,
                        path TEXT NOT NULL
                    );
                    CREATE TABLE ARTIFACTS (
                        uid TEXT PRIMARY KEY,
                        kind TEXT NOT NULL,
                        path TEXT NOT NULL,
                        status TEXT NOT NULL,
                        applies_when TEXT NOT NULL
                    );
                    CREATE TABLE ALIASES (
                        alias TEXT PRIMARY KEY,
                        canonical_uid TEXT NOT NULL
                    );
                    CREATE TABLE TARGET_FILES (
                        adr_id TEXT NOT NULL,
                        glob_pattern TEXT NOT NULL
                    );
                    CREATE TABLE ENGINES (
                        id TEXT PRIMARY KEY,
                        layer TEXT NOT NULL,
                        pkg TEXT NOT NULL,
                        deterministic INTEGER NOT NULL,
                        needs_gpu INTEGER NOT NULL,
                        min_ram_mb INTEGER NOT NULL,
                        domains TEXT NOT NULL,
                        forbidden TEXT NOT NULL
                    );
                    CREATE VIRTUAL TABLE ENGINES_FTS USING fts5(
                        id, layer, pkg, domains
                    );
                    """
                )
                for adr in adrs:
                    con.execute(
                        "INSERT INTO ADRS (id, title, status, scopes, applies_when, decision, path) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (
                            adr["id"],
                            adr["title"],
                            adr["status"],
                            json.dumps(adr["scopes"], allow_nan=False),
                            json.dumps(adr.get("applies_when", []), allow_nan=False),
                            adr["decision"],
                            adr["path"],
                        ),
                    )
                    for glob_pat in adr["scopes"]:
                        con.execute(
                            "INSERT INTO TARGET_FILES (adr_id, glob_pattern) VALUES (?, ?)",
                            (adr["id"], glob_pat),
                        )
                artifacts, aliases = _collect_promoted_artifacts_and_aliases(root_res, adrs)
                con.executemany(
                    "INSERT INTO ARTIFACTS (uid, kind, path, status, applies_when) VALUES (?, ?, ?, ?, ?)",
                    artifacts,
                )
                con.executemany(
                    "INSERT INTO ALIASES (alias, canonical_uid) VALUES (?, ?)",
                    aliases,
                )
                for eng in engines:
                    eng_id = str(eng["id"]).strip()
                    layer_val = eng.get("layer", "")
                    pkg_val = eng.get("pkg", "")
                    if not isinstance(layer_val, str) or not isinstance(pkg_val, str):
                        raise ValueError(f"Catalog engine {eng_id!r} layer and pkg must be strings.")
                    det_flag = _strict_bool_flag(eng.get("deterministic", False), "deterministic", eng_id)
                    gpu_flag = _strict_bool_flag(eng.get("needs_gpu", False), "needs_gpu", eng_id)
                    ram_val = _strict_nonneg_int(eng.get("min_ram_mb", 0), "min_ram_mb", eng_id)
                    domains = eng.get("domains", [])
                    forbidden = eng.get("forbidden", [])
                    if (
                        not isinstance(domains, list)
                        or not all(isinstance(d, str) and d.strip() for d in domains)
                        or not isinstance(forbidden, list)
                        or not all(isinstance(f, str) and f.strip() for f in forbidden)
                    ):
                        raise ValueError(f"Catalog engine {eng_id!r} domains/forbidden must be lists of non-empty strings.")
                    con.execute(
                        "INSERT INTO ENGINES (id, layer, pkg, deterministic, needs_gpu, min_ram_mb, domains, forbidden) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            eng_id,
                            layer_val,
                            pkg_val,
                            det_flag,
                            gpu_flag,
                            ram_val,
                            json.dumps(domains, allow_nan=False),
                            json.dumps(forbidden, allow_nan=False),
                        ),
                    )
                    con.execute(
                        "INSERT INTO ENGINES_FTS (id, layer, pkg, domains) VALUES (?, ?, ?, ?)",
                        (
                            eng_id,
                            layer_val,
                            pkg_val,
                            " ".join(domains),
                        ),
                    )
        finally:
            con.close()
        post_stat = os.lstat(tmp_db)
        if not stat.S_ISREG(post_stat.st_mode) or _is_reparse_or_symlink(tmp_db):
            raise ValueError(f"Temporary database mutated to non-regular entry before publish: {tmp_db}")
        if init_stat.st_ino and post_stat.st_ino and (init_stat.st_dev, init_stat.st_ino) != (post_stat.st_dev, post_stat.st_ino):
            raise ValueError(f"Temporary database identity changed before publish: {tmp_db}")
        verified_dest = _ensure_contained_path(db_arg, root_res, must_exist_file=False)
        if _lexists(verified_dest) and not _is_regular_file_nofollow(verified_dest):
            raise ValueError(f"Database destination mutated to non-regular entry before publish: {verified_dest}")
        os.replace(tmp_db, verified_dest)
    except BaseException:
        try:
            if _is_regular_file_nofollow(tmp_db):
                cur_st = os.lstat(tmp_db)
                if not init_stat.st_ino or (cur_st.st_dev, cur_st.st_ino) == (init_stat.st_dev, init_stat.st_ino):
                    tmp_db.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return {
        "status": "INDEXED",
        "adrs": len(adrs),
        "artifacts": len(artifacts),
        "aliases": len(aliases),
        "engines": len(engines),
        "db": safe_db.relative_to(root_res).as_posix(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Rebuild Spec Governor SQLite FTS5 index.")
    parser.add_argument("--repo-root", default=None)
    parser.add_argument("--catalog", default=None)
    parser.add_argument("--db", default=None)
    args = parser.parse_args(argv)

    raw_root = _validate_raw_path_input(args.repo_root, "--repo-root") if args.repo_root is not None else None
    raw_cat = _validate_raw_path_input(args.catalog, "--catalog") if args.catalog is not None else None
    raw_db = _validate_raw_path_input(args.db, "--db") if args.db is not None else None
    summary = build_index(repo_root=raw_root, catalog_path=raw_cat, db_path=raw_db)
    _write_utf8_json_stdout(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
