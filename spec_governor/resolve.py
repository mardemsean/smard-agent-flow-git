#!/usr/bin/env python3
"""
Deterministic Spec Governor SQLite FTS5 resolver (`spec_governor/resolve.py`).

Guarantees:
  - Polynomial-time (`O(N * M)`) iterative glob matcher with zero regex backtracking and exact end-of-string
    matching (rejecting control characters, trailing newlines, and `:` segment drive/stream tokens).
  - Read-only SQLite URI (`mode=ro`) inside an explicit `BEGIN` read snapshot transaction, validating SQLite
    file extensions, non-negative integer `--ram`, and strict non-empty path arguments.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote

_RAW_HERE = Path(__file__).parent
_RAW_REPO_ROOT = _RAW_HERE.parent
_ACTIVE_ADR_STATUSES = {"accepted", "ratified", "active", "in_force"}
_DRAFT_ADR_STATUSES = {"proposed", "draft"}


def _load_indexer():
    if "spec_governor.indexer" in sys.modules:
        mod = sys.modules["spec_governor.indexer"]
        mod_file = getattr(mod, "__file__", "")
        if mod_file and Path(mod_file).name == "indexer.py":
            return mod
    idx_path = _RAW_HERE / "indexer.py"
    st_here = os.lstat(_RAW_HERE)
    st_idx = os.lstat(idx_path)
    if os.path.islink(_RAW_HERE) or os.path.islink(idx_path) or not os.path.isfile(idx_path):
        raise RuntimeError(f"Refusing to load symlinked or non-regular Spec Governor indexer at {idx_path}")
    _ = (st_here, st_idx)
    spec = importlib.util.spec_from_file_location("spec_governor.indexer", idx_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load Spec Governor indexer at {idx_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["spec_governor.indexer"] = mod
    spec.loader.exec_module(mod)
    return mod


indexer = _load_indexer()


def _normalize_posix_relpath(raw: str, allow_glob: bool = False) -> str:
    if not raw:
        return ""
    if not raw.strip():
        raise ValueError("Target path or glob must not be whitespace-only.")
    if "\r" in raw or "\n" in raw or "\x00" in raw:
        raise ValueError(f"Target path or glob contains newline/control characters: {raw!r}")
    norm = raw.replace("\\", "/")
    if norm.startswith("/"):
        raise ValueError(f"Target path must be repository-relative, got {raw!r}")
    stack: list[str] = []
    for seg in norm.split("/"):
        if ":" in seg:
            raise ValueError(f"Target path or glob must not contain ':' in segment {seg!r}: {raw!r}")
        if seg in {"", "."}:
            continue
        if seg == "..":
            if not stack:
                raise ValueError(f"Target path escapes repository root via '..': {raw!r}")
            stack.pop()
        else:
            stack.append(seg)
    return "/".join(stack)


def _match_single_segment(seg: str, pat: str) -> bool:
    """Linear/quadratic DP wildcard matcher (`*` and `?` within a single path segment — zero backtracking)."""
    si = 0
    pi = 0
    star_idx = -1
    match_si = 0
    sn = len(seg)
    pn = len(pat)
    while si < sn:
        if pi < pn and pat[pi] == "*":
            star_idx = pi
            match_si = si
            pi += 1
        elif pi < pn and (pat[pi] == "?" or pat[pi] == seg[si]):
            si += 1
            pi += 1
        elif star_idx != -1:
            pi = star_idx + 1
            match_si += 1
            si = match_si
        else:
            return False
    while pi < pn and pat[pi] == "*":
        pi += 1
    return pi == pn


def _match_posix_glob(rel_path: str, pattern: str) -> bool:
    """Polynomial-time `O(S * P)` segment DP glob matcher supporting `*`, `?`, and `**` without regexes."""
    if "\r" in rel_path or "\n" in rel_path or "\x00" in rel_path:
        return False
    pat = _normalize_posix_relpath(pattern, allow_glob=True)
    if pat in {"", "**", "**/*"}:
        return True
    path_segs = rel_path.split("/") if rel_path else []
    raw_pat_segs = pat.split("/")
    pat_segs: list[str] = []
    for ps in raw_pat_segs:
        if ps == "**" and pat_segs and pat_segs[-1] == "**":
            continue
        pat_segs.append(ps)

    n = len(path_segs)
    m = len(pat_segs)
    dp = [[False] * (n + 1) for _ in range(m + 1)]
    dp[0][0] = True
    for i in range(1, m + 1):
        p_seg = pat_segs[i - 1]
        if p_seg == "**":
            run_true = False
            for j in range(n + 1):
                if dp[i - 1][j]:
                    run_true = True
                dp[i][j] = run_true
        elif "**" in p_seg:
            collapsed = p_seg
            while "**" in collapsed:
                collapsed = collapsed.replace("**", "*")
            for j in range(1, n + 1):
                if dp[i - 1][j - 1] and _match_single_segment(path_segs[j - 1], collapsed):
                    dp[i][j] = True
        else:
            for j in range(1, n + 1):
                if dp[i - 1][j - 1] and _match_single_segment(path_segs[j - 1], p_seg):
                    dp[i][j] = True
    return dp[m][n]


def _matches_any_glob(rel_path: str, globs: list[str]) -> bool:
    if "\r" in rel_path or "\n" in rel_path or "\x00" in rel_path:
        return False
    norm = _normalize_posix_relpath(rel_path, allow_glob=False)
    for pat in globs:
        if _match_posix_glob(norm, pat):
            return True
    return False


def _sqlite_ro_uri(db_file: Path) -> str:
    posix_str = db_file.resolve(strict=True).as_posix()
    if posix_str.startswith("//"):
        return f"file://{quote(posix_str, safe='/:')}?mode=ro"
    if not posix_str.startswith("/"):
        posix_str = "/" + posix_str
    return f"file:{quote(posix_str, safe='/:')}?mode=ro"


def resolve_context(
    repo_root: Path | str | None = None,
    target_path: str = "",
    domain: str = "",
    deterministic_only: bool = False,
    max_ram_mb: int | None = None,
    query: str = "",
    db_path: Path | str | None = None,
    include_drafts: bool = False,
) -> dict[str, Any]:
    if max_ram_mb is not None and (type(max_ram_mb) is not int or max_ram_mb < 0):
        raise ValueError(f"max_ram_mb must be a non-negative integer, got {max_ram_mb!r}")
    for lbl, txt in (("domain", domain), ("query", query)):
        if "\x00" in txt or "\r" in txt or "\n" in txt:
            raise ValueError(f"{lbl} contains forbidden control/newline characters.")

    root_res = indexer._validate_repo_root(repo_root if repo_root is not None else _RAW_REPO_ROOT)
    norm_target = _normalize_posix_relpath(target_path, allow_glob=False) if target_path else ""
    raw_db = indexer._validate_raw_path_input(db_path, "db_path") if db_path is not None else (root_res / "spec_governor" / "index.db")
    safe_db = indexer._ensure_contained_path(raw_db, root_res, must_exist_file=False)
    if safe_db.suffix.lower() not in indexer._ALLOWED_DB_SUFFIXES:
        raise ValueError(f"Database path must use a SQLite extension ({sorted(indexer._ALLOWED_DB_SUFFIXES)}): {safe_db}")
    if not indexer._lexists(safe_db):
        indexer.build_index(
            repo_root=root_res,
            catalog_path=None,
            db_path=safe_db,
        )
    safe_db = indexer._ensure_contained_regular_file(safe_db, root_res)

    allowed_statuses = _ACTIVE_ADR_STATUSES | (_DRAFT_ADR_STATUSES if include_drafts else set())
    con = sqlite3.connect(_sqlite_ro_uri(safe_db), uri=True, isolation_level=None)
    con.row_factory = sqlite3.Row
    try:
        con.execute("BEGIN")
        applicable_adrs: list[dict[str, Any]] = []
        for row in con.execute("SELECT id, title, status, scopes, decision, path FROM ADRS ORDER BY id"):
            scopes = json.loads(row["scopes"])
            status_norm = str(row["status"]).lower()
            if status_norm not in allowed_statuses:
                continue
            if not norm_target or _matches_any_glob(norm_target, scopes):
                applicable_adrs.append(
                    {
                        "id": row["id"],
                        "title": row["title"],
                        "status": row["status"],
                        "scopes": scopes,
                        "path": row["path"],
                        "decision": row["decision"],
                    }
                )

        fts_ids: set[str] | None = None
        if query.strip():
            cleaned_q = query.replace("\x00", " ").replace('"', " ")
            safe_tokens = [tok for tok in cleaned_q.split() if any(ch.isalnum() for ch in tok)]
            if not safe_tokens:
                fts_ids = set()
            else:
                fts_expr = " OR ".join('"' + t.replace('"', '""') + '"' for t in safe_tokens)
                rows = con.execute("SELECT id FROM ENGINES_FTS WHERE ENGINES_FTS MATCH ?", (fts_expr,)).fetchall()
                fts_ids = {str(r["id"]) for r in rows}

        candidates: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        norm_domain = domain.strip().lower()
        for row in con.execute("SELECT * FROM ENGINES ORDER BY deterministic DESC, min_ram_mb ASC, id ASC"):
            eng_id = str(row["id"])
            domains = json.loads(row["domains"])
            forbidden = json.loads(row["forbidden"])
            reasons: list[str] = []
            if deterministic_only and not row["deterministic"]:
                reasons.append("non-deterministic engine excluded by --deterministic-only")
            if max_ram_mb is not None and int(row["min_ram_mb"]) > max_ram_mb:
                reasons.append(f"min_ram_mb={row['min_ram_mb']} exceeds cap {max_ram_mb}")
            if norm_domain and norm_domain not in {str(d).strip().lower() for d in domains}:
                reasons.append(f"domain {domain!r} not in {domains}")
            if fts_ids is not None and eng_id not in fts_ids:
                reasons.append(f"did not match FTS5 query {query!r}")

            item = {
                "id": eng_id,
                "layer": row["layer"],
                "pkg": row["pkg"],
                "deterministic": bool(row["deterministic"]),
                "needs_gpu": bool(row["needs_gpu"]),
                "min_ram_mb": int(row["min_ram_mb"]),
                "domains": domains,
                "forbidden": forbidden,
            }
            if reasons:
                rejected.append({"id": eng_id, "reasons": reasons})
            else:
                candidates.append(item)
        con.execute("COMMIT")
    finally:
        con.close()

    has_filter = bool(norm_domain or deterministic_only or max_ram_mb is not None or query.strip())
    status = "UNSATISFIABLE" if (has_filter and not candidates) else "RESOLVED"
    winner = candidates[0] if candidates else None
    all_forbidden: list[str] = []
    for c in candidates:
        for f in c["forbidden"]:
            if f not in all_forbidden:
                all_forbidden.append(f)

    return {
        "status": status,
        "target_path": norm_target if norm_target else "**",
        "applicable_adrs": applicable_adrs,
        "winner": winner,
        "alternatives": candidates[1:],
        "rejected": rejected,
        "forbidden": all_forbidden,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Resolve active ADRs and reference engines via SQLite FTS5.")
    parser.add_argument("--repo-root", default=None)
    parser.add_argument("--db", default=None, help="Optional database path inside repo-root.")
    parser.add_argument("--path", default="", help="Repo-relative target file path.")
    parser.add_argument("--domain", default="", help="Domain tag filter.")
    parser.add_argument("--deterministic-only", action="store_true")
    parser.add_argument("--include-drafts", action="store_true", help="Also include proposed/draft ADRs.")
    parser.add_argument("--ram", type=int, default=None, help="Maximum RAM budget in MB.")
    parser.add_argument("--q", default="", help="FTS5 keyword query.")
    parser.add_argument("--strict", action="store_true", help="Exit 2 when status is UNSATISFIABLE.")
    args = parser.parse_args(argv)

    raw_root = indexer._validate_raw_path_input(args.repo_root, "--repo-root") if args.repo_root is not None else None
    raw_db = indexer._validate_raw_path_input(args.db, "--db") if args.db is not None else None
    result = resolve_context(
        repo_root=raw_root,
        target_path=args.path,
        domain=args.domain,
        deterministic_only=args.deterministic_only,
        max_ram_mb=args.ram,
        query=args.q,
        db_path=raw_db,
        include_drafts=args.include_drafts,
    )
    indexer._write_utf8_json_stdout(result)
    if args.strict and result["status"] != "RESOLVED":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
