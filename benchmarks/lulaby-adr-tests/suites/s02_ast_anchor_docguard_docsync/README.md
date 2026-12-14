# Suite 02 — Deterministic AST Anchors (`raccioly/docguard` vs `ubgo/docsync`)

Self-contained empirical benchmark evaluating deterministic code-to-requirement / code-to-doc anchoring on Windows 11 (NTFS, CRLF, UTF-8 BOM, Node.js, Python, Rust, and PowerShell 7):

- **`raccioly/docguard` v0.51.0** (`docguard-cli@0.51.0`, deterministic `.docguard-anchor-lock.jsonl` + `docguard guard`, without `--semantic`)
- **`ubgo/docsync` `ds/v0.1.10`** (`ds check --json` with `DS_UPDATE=off` and `--no-update`)

## Running the Suite

From `benchmarks/lulaby-adr-tests/`:

```powershell
pytest suites/s02_ast_anchor_docguard_docsync/test_suite.py -v
```

Or standalone via Python:

```powershell
python suites/s02_ast_anchor_docguard_docsync/test_suite.py
```

All tool binaries are isolated locally in `.bench-tools/s02/` (git-ignored) and structured measurements are written to `metrics/02-docguard-vs-docsync.json`.
